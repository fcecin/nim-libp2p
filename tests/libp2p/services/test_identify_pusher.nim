# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, sets]
import chronos, results, stew/byteutils
import
  ../../../libp2p/[
    builders,
    connmanager,
    multistream,
    muxers/mplex/coder,
    muxers/mplex/mplex,
    muxers/muxer,
    muxers/yamux/yamux,
    peerid,
    peerstore,
    protocols/identify,
    protocols/protocol,
    services/identify_pusher,
    stream/bridgestream,
    stream/connection,
    stream/lpstream,
    switch,
  ]
import
  ../../tools/
    [crypto, futures, lifecycle, metrics_utils, multiaddress, switch_builder, unittest]

privateAccess(BridgeStream)
privateAccess(IdentifyPush)
privateAccess(IdentifyPusher)

const
  MaxPushSize = 64 * 1024
  # A push that must reach its half-close needs this much time for its negotiation.
  ShortCloseTimeout = 500.milliseconds
  # With this limit, only an EOF or a cancel can end a push during a test.
  NoCloseTimeout = 1.hours

type
  Muxing {.pure.} = enum
    Yamux
    Mplex
    Quic

  SilentMuxer = ref object of Muxer
    ## Opens no stream. Each attempt waits, and fails when `refuse` fires.
    refuse: AsyncEvent

  ScriptedStream = ref object of MuxedStream
    ## Yields `replies` to its reader, then blocks until cancelled.
    replies: seq[byte]
    isReading: AsyncEvent ## Fires when a read finds no more replies.
    openReads: int

  ScriptedMuxer = ref object of Muxer ## Opens `stream`.
    stream: ScriptedStream

  HeldPush = ref object of LPProtocol
    ## Reads a push and keeps its side of the stream open.
    gotPush: AsyncEvent
    streamEnded: AsyncEvent ## Fires when the sender ends the stream.

  LinkedPeer = object
    ## A switch that does not listen, and a peer on an in-memory connection.
    switch: Switch
    pusher: IdentifyPusher
    conn: BridgeStream
    remote: Muxer

  FrameMatcher = proc(frame: seq[byte]): bool {.gcsafe, raises: [].}

method newStream*(
    m: SilentMuxer, name: string = "", lazy: bool = false
): Future[MuxedStream] {.async: (raises: [CancelledError, LPStreamError, MuxerError]).} =
  await m.refuse.wait()
  raise newException(MuxerError, "stream refused")

proc newSilentMuxer(
    peerId = PeerId.random(), dir: Direction = Direction.In
): SilentMuxer =
  SilentMuxer(connection: Connection.new(peerId, dir), refuse: newAsyncEvent())

method readOnce*(
    s: ScriptedStream, pbytes: pointer, nbytes: int
): Future[int] {.async: (raises: [CancelledError, LPStreamError]).} =
  let count = min(nbytes, s.replies.len)
  if count > 0:
    copyMem(pbytes, addr s.replies[0], count)
    s.replies = s.replies[count .. ^1]
    return count

  s.openReads.inc()
  s.isReading.fire()
  try:
    await waitForCancellation()
  finally:
    # Delay cleanup so an unawaited cancel leaves openReads > 0.
    await noCancel sleepAsync(10.milliseconds) #nolint
    s.openReads.dec()

method write*(
    s: ScriptedStream, msg: sink seq[byte]
): Future[void] {.async: (raises: [CancelledError, LPStreamError]).} =
  discard

method closeWrite*(s: ScriptedStream): Future[void] {.async: (raises: []).} =
  discard

method newStream*(
    m: ScriptedMuxer, name: string = "", lazy: bool = false
): Future[MuxedStream] {.async: (raises: [CancelledError, LPStreamError, MuxerError]).} =
  m.stream

proc newScriptedMuxer(): ScriptedMuxer =
  ## The replies accept the IdentifyPush protocol, and no EOF comes after them.
  var replies: seq[byte]
  for line in ["/multistream/1.0.0\n", string(IdentifyPushCodec) & "\n"]:
    replies.add(byte(line.len))
    replies.add(line.toBytes())
  let stream =
    ScriptedStream(replies: replies, isReading: newAsyncEvent(), dir: Direction.Out)
  stream.initStream()
  ScriptedMuxer(
    connection: Connection.new(PeerId.random(), Direction.In), stream: stream
  )

proc newHeldPush(): HeldPush =
  let held = HeldPush(gotPush: newAsyncEvent(), streamEnded: newAsyncEvent())

  proc handle(stream: Stream, _: ProtoCodec) {.async: (raises: [CancelledError]).} =
    try:
      discard await stream.readLp(MaxPushSize)
      held.gotPush.fire()
      await stream.join()
      held.streamEnded.fire()
    except LPStreamError:
      discard
    finally:
      await noCancel stream.close()

  held.handler = handle
  held.codec = IdentifyPushCodec
  held

proc makeBuilder(muxing: Muxing): SwitchBuilder =
  case muxing
  of Muxing.Yamux:
    SwitchBuilder
      .new()
      .withRng(rng())
      .withNoise()
      .withAddress(TcpAutoAddress)
      .withTcpTransport()
      .withYamux()
  of Muxing.Mplex:
    makeStandardSwitchBuilder(TcpAutoAddress)
  of Muxing.Quic:
    makeStandardSwitchBuilder(QuicAutoAddress)

proc newMuxer(muxing: Muxing, conn: Connection): Muxer =
  let muxer =
    case muxing
    of Muxing.Yamux:
      Muxer(Yamux.new(conn))
    of Muxing.Mplex:
      Muxer(Mplex.new(conn))
    of Muxing.Quic:
      raiseAssert "QUIC has no muxer over a connection"
  muxer.handler = muxer.handle()
  muxer

proc outboundResets(muxing: Muxing): float64 =
  let stream =
    case muxing
    of Muxing.Yamux: "YamuxStream"
    of Muxing.Mplex: "LPChannel"
    of Muxing.Quic: "QuicStream"
  metricValue(libp2p_stream_resets, [stream, "out"])

proc identifyPusher(switch: Switch): IdentifyPusher =
  for service in switch.services:
    if service of IdentifyPusher:
      return IdentifyPusher(service)
  raiseAssert "the switch has no IdentifyPusher"

proc startPusher(switch: Switch): Future[IdentifyPusher] {.async.} =
  let pusher = IdentifyPusher.new(switch)
  await pusher.start(switch)
  pusher

proc triggerIdentified(switch: Switch, peerId: PeerId) {.async.} =
  await switch.connManager.triggerPeerEvents(
    peerId, PeerEvent(kind: PeerEventKind.Identified, initiator: false)
  )

proc triggerBroadcast(switch: Switch, agent = "first agent") =
  ## The pusher sends only when the metadata changes.
  switch.localPeerInfo.setMetadata("test/1.0.0", agent)

proc storePeer(switch: Switch, muxer: Muxer) {.async.} =
  ## Connects a peer that supports IdentifyPush.
  let peerId = muxer.connection.peerId
  switch.peerStore[ProtoBook][peerId] = @[IdentifyPushCodec]
  let stored = await switch.connManager.storeMuxer(muxer)
  check stored.isOk()

proc closeStored(switch: Switch, muxer: Muxer) {.async.} =
  ## Closes `muxer` and waits until the `Disconnected` handlers ran.
  let disconnected = newAsyncEvent()

  proc onDisconnected(_: PeerId, _: ConnEvent) {.async: (raises: [CancelledError]).} =
    disconnected.fire()

  switch.addConnEventHandler(onDisconnected, ConnEventKind.Disconnected)
  await muxer.close()
  await disconnected.wait()

proc connectTracked(receiver, sender: Switch) {.async.} =
  ## Connects the switches and waits until the pusher of `sender` tracks `receiver`.
  let identified = newAsyncEvent()

  proc onIdentified(_: PeerId, _: PeerEvent) {.async: (raises: [CancelledError]).} =
    identified.fire()

  sender.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  await receiver.connect(sender)
  await identified.wait()
  check receiver.peerId in sender.identifyPusher().pushPeers

proc linkPeer(
    muxing: Muxing,
    closeTimeout: Duration,
    onStream: proc(stream: MuxedStream): Future[void] {.async: (raises: []).},
): Future[LinkedPeer] {.async.} =
  let
    switch = makeStandardSwitch(TcpAutoAddress)
    pusher = IdentifyPusher.new(switch, closeTimeout)
    (conn, remoteConn) = bridgedConnections(dirA = Direction.Out, dirB = Direction.In)
    remote = muxing.newMuxer(remoteConn)
  await pusher.start(switch)
  remote.streamHandler = onStream
  conn.peerId = PeerId.random()

  await switch.storePeer(muxing.newMuxer(conn))
  await switch.triggerIdentified(conn.peerId)
  LinkedPeer(switch: switch, pusher: pusher, conn: conn, remote: remote)

proc unlink(peer: LinkedPeer) {.async.} =
  await peer.conn.close()
  await peer.pusher.stop(peer.switch)
  await peer.switch.connManager.stop()
  await peer.remote.close()
  await peer.remote.handler

proc holdWrites(peer: LinkedPeer, isHeld: FrameMatcher): AsyncEvent =
  ## Holds the frames that `isHeld` matches until the connection closes.
  ## The returned event fires when a frame is on hold.
  let
    conn = peer.conn
    forward = conn.writeHandler
    onHold = newAsyncEvent()
  conn.writeHandler = proc(
      frame: sink seq[byte]
  ) {.async: (raises: [CancelledError, LPStreamError]).} =
    if isHeld(frame):
      onHold.fire()
      await conn.join()
      raise newLPStreamClosedError()
    await forward(move(frame))
  onHold

proc isHalfClose(muxing: Muxing, frame: seq[byte]): bool =
  ## True for the frame that ends our side of a stream.
  case muxing
  of Muxing.Yamux:
    # The flags end at index 3, and their third bit is `Fin`.
    frame.len == 12 and (frame[3] and 0b100) != 0
  of Muxing.Mplex:
    MessageType(frame[0] and 0b111) == MessageType.CloseOut
  of Muxing.Quic:
    false

suite "IdentifyPusher - tracked peers":
  teardown:
    checkTrackers()

  asyncTest "an Identified event after the disconnect does not track the peer":
    let
      switch = makeStandardSwitch(TcpAutoAddress)
      pusher = await switch.startPusher()
      muxer = newSilentMuxer()
      peerId = muxer.connection.peerId
    defer:
      await pusher.stop(switch)
      await switch.connManager.stop()

    await switch.storePeer(muxer)
    await switch.triggerIdentified(peerId)
    check peerId in pusher.pushPeers

    await switch.closeStored(muxer)
    check peerId notin pusher.pushPeers

    await switch.triggerIdentified(peerId)
    check:
      IdentifyPushCodec in switch.peerStore[ProtoBook][peerId]
      peerId notin pusher.pushPeers

  asyncTest "a push that arrives after the disconnect does not track the peer":
    let
      switch = makeStandardSwitch(TcpAutoAddress)
      pusher = await switch.startPusher()
      muxer = newSilentMuxer()
      peerId = muxer.connection.peerId
      info = IdentifyInfo(peerId: peerId, protos: @[IdentifyPushCodec])
    defer:
      await pusher.stop(switch)
      await switch.connManager.stop()

    await switch.storePeer(muxer)
    await pusher.identifyPush.identifyHandler(info)
    check peerId in pusher.pushPeers

    await switch.closeStored(muxer)
    await pusher.identifyPush.identifyHandler(info)
    check peerId notin pusher.pushPeers

  asyncTest "a push with only addresses keeps the peer":
    let
      held = newHeldPush()
      sender = Muxing.Mplex.makeBuilder().withIdentifyPusher().build()
      receiver = Muxing.Mplex.makeBuilder().build()
      pusher = sender.identifyPusher()
    pusher.closeTimeout = NoCloseTimeout
    receiver.mount(held)
    startAndDeferStop(@[sender, receiver])
    await receiver.connectTracked(sender)

    let
      newAddr = MultiAddress.init("/ip4/192.0.2.1/tcp/4040").tryGet()
      info = IdentifyInfo(peerId: receiver.peerId, addrs: @[newAddr])
    await pusher.identifyPush.identifyHandler(info)
    check:
      sender.peerStore[AddressBook][receiver.peerId] == @[newAddr]
      receiver.peerId in pusher.pushPeers

    sender.triggerBroadcast()
    await held.gotPush.wait()

  asyncTest "a push that lists other protocols removes the peer":
    let
      switch = makeStandardSwitch(TcpAutoAddress)
      pusher = await switch.startPusher()
      muxer = newSilentMuxer()
      peerId = muxer.connection.peerId
    defer:
      await pusher.stop(switch)
      await switch.connManager.stop()

    await switch.storePeer(muxer)
    await switch.triggerIdentified(peerId)
    check peerId in pusher.pushPeers

    await pusher.identifyPush.identifyHandler(
      IdentifyInfo(peerId: peerId, protos: @[ProtoCodec("/other/1.0.0")])
    )
    check peerId notin pusher.pushPeers

  asyncTest "a peer that disconnects before its Joined event is not tracked":
    let
      switch = makeStandardSwitch(TcpAutoAddress)
      pusher = await switch.startPusher()
      muxer = newSilentMuxer()
      peerId = muxer.connection.peerId
      connected = newAsyncEvent()
    var leftEvents = 0

    proc holdConnected(_: PeerId, _: ConnEvent) {.async: (raises: [CancelledError]).} =
      await connected.wait()

    proc countLeft(_: PeerId, _: PeerEvent) {.async: (raises: [CancelledError]).} =
      leftEvents.inc()

    # `Joined` waits for each `Connected` handler, but inbound streams do not.
    switch.addConnEventHandler(holdConnected, ConnEventKind.Connected)
    switch.addPeerEventHandler(countLeft, PeerEventKind.Left)
    let storing = switch.storePeer(muxer)
    defer:
      connected.fire()
      await storing
      await pusher.stop(switch)
      await switch.connManager.stop()

    await pusher.identifyPush.identifyHandler(
      IdentifyInfo(peerId: peerId, protos: @[IdentifyPushCodec])
    )
    check peerId in pusher.pushPeers

    await switch.closeStored(muxer)
    check:
      leftEvents == 0
      peerId notin pusher.pushPeers

  asyncTest "a peer stays tracked while one of its connections is open":
    let
      switch = makeStandardSwitchBuilder(TcpAutoAddress).withMaxConnsPerPeer(2).build()
      pusher = await switch.startPusher()
      peerId = PeerId.random()
      first = newSilentMuxer(peerId, Direction.In)
      second = newSilentMuxer(peerId, Direction.Out)
    defer:
      await pusher.stop(switch)
      await switch.connManager.stop()

    await switch.storePeer(first)
    await switch.storePeer(second)
    await switch.triggerIdentified(peerId)

    await switch.closeStored(first)
    check peerId in pusher.pushPeers

    await switch.closeStored(second)
    check peerId notin pusher.pushPeers

suite "IdentifyPusher - pushes in flight":
  teardown:
    checkTrackers()

  asyncTest "stop ends each push after one push ended":
    let
      switch = makeStandardSwitch(TcpAutoAddress)
      pusher = await switch.startPusher()
      muxers = newSeqWith(3, newSilentMuxer())
    defer:
      await switch.connManager.stop()

    for muxer in muxers:
      await switch.storePeer(muxer)
      await switch.triggerIdentified(muxer.connection.peerId)

    switch.triggerBroadcast()
    let pushes = pusher.ongoingSend
    check:
      pushes.len == muxers.len
      pushes.allIt(not it.finished())

    # The pusher starts its pushes in the order of `pushPeers`.
    let firstPeer = pusher.pushPeers.toSeq()[0]
    for muxer in muxers:
      if muxer.connection.peerId == firstPeer:
        muxer.refuse.fire()
    await pushes[0]
    check pushes.countIt(it.finished()) == 1

    await pusher.stop(switch)
    check:
      pushes[1 .. ^1].allIt(it.cancelled())
      pusher.ongoingSend.len == 0

  asyncTest "a new broadcast drops the pushes that ended":
    let
      switch = makeStandardSwitch(TcpAutoAddress)
      pusher = await switch.startPusher()
      muxers = newSeqWith(3, newSilentMuxer())
    defer:
      await pusher.stop(switch)
      await switch.connManager.stop()

    for muxer in muxers:
      muxer.refuse.fire()
      await switch.storePeer(muxer)
      await switch.triggerIdentified(muxer.connection.peerId)

    switch.triggerBroadcast("first agent")
    await allFutures(pusher.ongoingSend)
    switch.triggerBroadcast("second agent")
    check pusher.ongoingSend.len <= muxers.len

  for muxing in Muxing:
    asyncTest "a push closes its stream after the EOF on " & $muxing:
      let
        sender = muxing.makeBuilder().withIdentifyPusher().build()
        receiver = muxing.makeBuilder().withIdentifyPusher().build()
        pusher = sender.identifyPusher()
      pusher.closeTimeout = NoCloseTimeout
      startAndDeferStop(@[sender, receiver])
      await receiver.connectTracked(sender)

      let resets = muxing.outboundResets()
      sender.triggerBroadcast()
      let pushes = pusher.ongoingSend
      check pushes.len == 1

      await allFutures(pushes)
      check:
        pushes.allIt(it.completed())
        muxing.outboundResets() == resets

    asyncTest "a push resets a stream that gets no EOF on " & $muxing:
      let
        held = newHeldPush()
        sender = muxing.makeBuilder().withIdentifyPusher().build()
        receiver = muxing.makeBuilder().build()
        pusher = sender.identifyPusher()
      pusher.closeTimeout = ShortCloseTimeout
      receiver.mount(held)
      startAndDeferStop(@[sender, receiver])
      await receiver.connectTracked(sender)

      let resets = muxing.outboundResets()
      sender.triggerBroadcast()
      let pushes = pusher.ongoingSend
      check pushes.len == 1

      await held.gotPush.wait()
      await allFutures(pushes)
      check:
        pushes.allIt(it.completed())
        muxing.outboundResets() == resets + 1

      # Yamux sends no reset frame after its `Fin`.
      if muxing != Muxing.Yamux:
        await held.streamEnded.wait()

    asyncTest "stop cancels a push that waits for the EOF on " & $muxing:
      let
        held = newHeldPush()
        sender = muxing.makeBuilder().withIdentifyPusher().build()
        receiver = muxing.makeBuilder().build()
        pusher = sender.identifyPusher()
      pusher.closeTimeout = NoCloseTimeout
      receiver.mount(held)
      startAndDeferStop(@[sender, receiver])
      await receiver.connectTracked(sender)

      sender.triggerBroadcast()
      let pushes = pusher.ongoingSend
      check pushes.len == 1
      await held.gotPush.wait()

      await pusher.stop(sender)
      check pushes.allIt(it.cancelled())

  for muxing in Muxing.Yamux .. Muxing.Mplex:
    for isStopped in false .. true:
      let name = if isStopped: "stop cancels a push" else: "a push ends"
      asyncTest name & " while its half-close is blocked on " & $muxing:
        let remoteSelect = MultistreamSelect.new()
        remoteSelect.addHandler(newHeldPush())

        proc serveStream(stream: MuxedStream) {.async: (raises: []).} =
          await noCancel remoteSelect.handle(stream)

        proc matchHalfClose(frame: seq[byte]): bool =
          muxing.isHalfClose(frame)

        let
          closeTimeout = if isStopped: NoCloseTimeout else: ShortCloseTimeout
          peer = await muxing.linkPeer(closeTimeout, serveStream)
        defer:
          await peer.unlink()

        let onHold = peer.holdWrites(matchHalfClose)
        peer.switch.triggerBroadcast()
        let pushes = peer.pusher.ongoingSend
        check pushes.len == 1
        await onHold.wait()

        if isStopped:
          await peer.pusher.stop(peer.switch)
        else:
          await allFutures(pushes)
        check:
          pushes.allIt(it.cancelled() == isStopped)
          # The end of one push must not close the connection.
          not peer.conn.closed()

  for muxing in Muxing.Yamux .. Muxing.Mplex:
    asyncTest "a push resets a stream that gets no protocol answer on " & $muxing:
      let streamEnded = newAsyncEvent()

      # An unread proposal would block the whole mplex connection.
      proc ignoreProposal(stream: MuxedStream) {.async: (raises: []).} =
        try:
          discard await stream.readLp(MaxPushSize)
          discard await stream.readLp(MaxPushSize)
          await stream.join()
          streamEnded.fire()
        except CancelledError, LPStreamError:
          discard
        await stream.close()

      let peer = await muxing.linkPeer(ShortCloseTimeout, ignoreProposal)
      defer:
        await peer.unlink()

      let resets = muxing.outboundResets()
      peer.switch.triggerBroadcast()
      let pushes = peer.pusher.ongoingSend
      check pushes.len == 1

      await allFutures(pushes)
      check:
        pushes.allIt(it.completed())
        muxing.outboundResets() == resets + 1
        not peer.conn.closed()
      await streamEnded.wait()

    asyncTest "a push resets a stream that blocks the message on " & $muxing:
      let remoteSelect = MultistreamSelect.new()
      remoteSelect.addHandler(newHeldPush())

      proc serveStream(stream: MuxedStream) {.async: (raises: []).} =
        await noCancel remoteSelect.handle(stream)

      # The frames of the negotiation are shorter than the message.
      proc matchMessage(frame: seq[byte]): bool =
        frame.len > 100

      let peer = await muxing.linkPeer(ShortCloseTimeout, serveStream)
      defer:
        await peer.unlink()

      let
        resets = muxing.outboundResets()
        onHold = peer.holdWrites(matchMessage)
      peer.switch.triggerBroadcast()
      let pushes = peer.pusher.ongoingSend
      check pushes.len == 1

      await onHold.wait()
      await allFutures(pushes)
      check:
        pushes.allIt(it.completed())
        muxing.outboundResets() == resets + 1
        not peer.conn.closed()

  # With no time left, `withTimeout` returns at once and does not cancel the read.
  for limit in [ZeroDuration, ShortCloseTimeout, NoCloseTimeout]:
    let closeTimeout = limit
    asyncTest "a push ends after its read for the EOF, limit " &
      $closeTimeout.milliseconds & "ms":
      let
        switch = makeStandardSwitch(TcpAutoAddress)
        pusher = IdentifyPusher.new(switch, closeTimeout)
        muxer = newScriptedMuxer()
      await pusher.start(switch)
      defer:
        await pusher.stop(switch)
        await switch.connManager.stop()

      await switch.storePeer(muxer)
      await switch.triggerIdentified(muxer.connection.peerId)
      switch.triggerBroadcast()
      let pushes = pusher.ongoingSend
      check pushes.len == 1
      await muxer.stream.isReading.wait()

      if closeTimeout == NoCloseTimeout:
        await pusher.stop(switch)
      else:
        await allFutures(pushes)
      check:
        muxer.stream.replies.len == 0
        muxer.stream.openReads == 0
        muxer.stream.closed()

  asyncTest "stop ends a push when the connection blocks the reset":
    let gotProposal = newAsyncEvent()

    proc matchAll(_: seq[byte]): bool =
      true

    # The remote peer reads the proposed protocol and gives no answer.
    proc ignoreProposal(stream: MuxedStream) {.async: (raises: []).} =
      try:
        discard await stream.readLp(MaxPushSize)
        discard await stream.readLp(MaxPushSize)
        gotProposal.fire()
        await stream.join()
      except CancelledError, LPStreamError:
        discard
      await stream.close()

    let peer = await Muxing.Yamux.linkPeer(NoCloseTimeout, ignoreProposal)
    defer:
      await peer.unlink()

    peer.switch.triggerBroadcast()
    let pushes = peer.pusher.ongoingSend
    check pushes.len == 1
    await gotProposal.wait()

    # From here, only the reset uses the limit.
    peer.pusher.closeTimeout = ShortCloseTimeout
    let onHold = peer.holdWrites(matchAll)
    let stopping = peer.pusher.stop(peer.switch)
    await onHold.wait()
    await stopping
    check pushes.allIt(it.cancelled())
