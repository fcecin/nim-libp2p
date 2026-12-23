# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## `IdentifyPusher` orchestrates the IdentifyPush protocol as a Switch Service.
##
## Tracks which connected peers advertise the IdentifyPush codec, keeps that
## set in sync with connect / disconnect / re-identify events, and broadcasts
## our updated `PeerInfo` to every tracked peer when triggered.
##
## ### Lifecycle
##
## - **start**: Mounts the IdentifyPush protocol, registers event handlers for
##   peer connect/disconnect, and enables
##   automatic broadcasting when peer info changes. Called by the switch after
##   it has been fully started.
## - **stop**: Cleans up event handlers, cancels any pending broadcasts and waits
##   until they end.
##
## ### Broadcasting Behavior
##
## Broadcasting is triggered automatically when:
## - The local `PeerInfo` changes (via observer pattern)
## - A peer connects and supports IdentifyPush
##
## It can also be triggered manually via `broadcast`. Each push is fire-and-forget
## and runs in the background.

{.push raises: [].}

import std/[sets, sequtils]
import chronos, chronicles
import
  ../protocols/identify,
  ../local_peer_info,
  ../peerid,
  ../peerstore,
  ../connmanager,
  ../multistream,
  ../stream/connection,
  ../muxers/muxer,
  ../utils/future,
  ../switch

export identify

logScope:
  topics = "libp2p identify"

const PushCloseTimeout = 5.seconds
  ## Limit for each wait on the remote peer during a push.

type
  PushSendFut = Future[void].Raising([CancelledError])

  IdentifyPusher* = ref object of Service
    identifyPush: IdentifyPush
    pushPeers: HashSet[PeerId]
    started: bool
    ongoingSend: seq[PushSendFut]
    connManager: ConnManager
    peerStore: PeerStore
    localPeerInfo: LocalPeerInfo
    closeTimeout: Duration
    onIdentifiedHandler: PeerEventHandler
    onDisconnectedHandler: ConnEventHandler
    onPeerInfoUpdated: PeerInfoObserver

proc new*(
    T: type IdentifyPusher, switch: Switch, closeTimeout: Duration = PushCloseTimeout
): T =
  ## `closeTimeout` limits each wait on the remote peer during a push.
  ## The protocol negotiation and the write of the message share one such limit.
  T(
    connManager: switch.connManager,
    peerStore: switch.peerStore,
    localPeerInfo: switch.localPeerInfo,
    closeTimeout: closeTimeout,
  )

proc closeAfterEof(
    stream: Stream, timeout: Duration
) {.async: (raises: [CancelledError]).} =
  ## Half-closes `stream`, waits for the EOF of the remote peer, and then closes it.
  ## If a wait exceeds `timeout`, the stream stays open and the caller must reset it.

  # The `join` keeps a cancel away from the write of the half-close. On such a
  # cancel, mplex closes the whole connection.
  if not await stream.closeWrite().join().withTimeout(timeout):
    return

  var buf: array[1, byte]
  let readFut = stream.readOnce(addr buf[0], buf.len)
  try:
    discard await readFut.withTimeout(timeout)
  finally:
    # The read writes to `buf`, so it must end before this proc does.
    # A zero timeout returns at once and leaves the read running.
    if not readFut.finished():
      await noCancel readFut.cancelAndWait()
  if stream.atEof():
    await stream.close()

proc sendOne(p: IdentifyPusher, peerId: PeerId) {.async: (raises: [CancelledError]).} =
  ## Sends an IdentifyPush message to a single peer.
  ##
  ## Opens a new stream via the peer's muxer, negotiates the IdentifyPush protocol,
  ## and pushes the current peer info. Errors are logged but do not propagate.

  let muxer = p.connManager.selectMuxer(peerId)
  if muxer.isNil:
    return
  var stream: Stream
  try:
    stream = await muxer.newStream()
    if stream.isNil:
      trace "could not open new stream", peerId
      return

    let
      deadline = Moment.now() + p.closeTimeout
      isSelected =
        MultistreamSelect.select(stream, IdentifyPushCodec).awaitWithDeadline(deadline)
    if isSelected:
      p.identifyPush.push(p.localPeerInfo.current(), stream).awaitWithDeadline(deadline)
      await stream.closeAfterEof(p.closeTimeout)
  except CancelledError as e:
    raise e
  except AsyncTimeoutError as e:
    trace "identify push timed out", err = e.msg, peerId
  except MuxerError as e:
    trace "failed to open stream for identify push", err = e.msg, peerId
  except MultiStreamError as e:
    trace "multistream negotiation failed for identify push", err = e.msg, peerId
  except LPStreamError as e:
    trace "stream error during identify push", err = e.msg, peerId
  finally:
    if not stream.isNil:
      # A closed stream ignores the reset. The reset has a limit because yamux
      # writes it to the connection, and a stalled peer can block that write.
      let resetFut = stream.reset()
      if not await noCancel resetFut.withTimeout(p.closeTimeout):
        await noCancel resetFut.cancelAndWait()

proc broadcast(p: IdentifyPusher) =
  ## Send an IdentifyPush message with our current `localPeerInfo` to every
  ## connected peer that advertises the IdentifyPush protocol.
  ## Each send runs as a background future; this proc returns immediately
  ## without blocking the caller.
  if not p.started:
    return

  # One pass before the loop.
  # A pass for each peer has a quadratic cost.
  p.ongoingSend.keepItIf(not it.finished())
  for peerId in p.pushPeers.toSeq():
    p.ongoingSend.add(p.sendOne(peerId))

proc updatePushPeer(
    p: IdentifyPusher, peerId: PeerId, protocols: openArray[ProtoCodec]
) =
  ## Tracks `peerId` only while it is connected and supports IdentifyPush.
  ## The peer can disconnect before this call. No later event would then remove it.
  if IdentifyPushCodec in protocols and peerId in p.connManager:
    p.pushPeers.incl(peerId)
  else:
    p.pushPeers.excl(peerId)

proc clearRuntime(p: IdentifyPusher) =
  ## Releases local handlers after they have been detached from the switch.
  p.onPeerInfoUpdated = nil
  p.onIdentifiedHandler = nil
  p.onDisconnectedHandler = nil
  p.identifyPush = nil

proc initRuntime(p: IdentifyPusher) =
  ## Creates the local handlers and protocol callback for a service run.

  p.clearRuntime() # ensure old references are cleared

  p.onPeerInfoUpdated = proc(
      _: PeerInfo, _: PeerInfoChangeKind
  ) {.gcsafe, raises: [].} =
    p.broadcast()

  p.onIdentifiedHandler = proc(
      peerId: PeerId, _: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    p.updatePushPeer(peerId, p.peerStore[ProtoBook][peerId])

  # `PeerEventKind.Left` is not sufficient here. A peer can send a push before its
  # `Joined` event, and a peer that disconnects before `Joined` gets no `Left`.
  p.onDisconnectedHandler = proc(
      peerId: PeerId, _: ConnEvent
  ) {.async: (raises: [CancelledError]).} =
    if peerId notin p.connManager:
      p.pushPeers.excl(peerId)

  p.identifyPush = IdentifyPush.new(
    proc(info: IdentifyInfo) {.async.} =
      if not p.started:
        return

      p.peerStore.updatePeerInfo(info)
      # A partial push can omit the protocols.
      # The peer store keeps the known ones.
      p.updatePushPeer(info.peerId, p.peerStore[ProtoBook][info.peerId])
  )

method start*(
    p: IdentifyPusher, switch: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  if p.started:
    warn "Identify push service is already started"
    return

  p.initRuntime()

  switch.tryMount(p.identifyPush).isOkOr:
    p.clearRuntime()
    raise error.toException(LPError, "IdentifyPusher could not mount IdentifyPush")
  p.localPeerInfo.addObserver(p.onPeerInfoUpdated)
  p.connManager.addPeerEventHandler(p.onIdentifiedHandler, PeerEventKind.Identified)
  p.connManager.addConnEventHandler(p.onDisconnectedHandler, ConnEventKind.Disconnected)

  p.started = true
  info "Identify push service started"

method stop*(p: IdentifyPusher, switch: Switch) {.async: (raises: [CancelledError]).} =
  if not p.started:
    warn "Identify push service is already stopped"
    return
  p.started = false

  p.connManager.removeConnEventHandler(
    p.onDisconnectedHandler, ConnEventKind.Disconnected
  )
  p.connManager.removePeerEventHandler(p.onIdentifiedHandler, PeerEventKind.Identified)
  p.localPeerInfo.removeObserver(p.onPeerInfoUpdated)
  discard switch.unmount(p.identifyPush)
  p.clearRuntime()

  p.pushPeers.clear()
  let pending = move(p.ongoingSend)
  await pending.cancelAndWait()

  info "Identify push service stopped"
