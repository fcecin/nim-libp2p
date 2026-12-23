# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, sets]
import chronos
import
  ../../../libp2p/[
    transports/tcptransport,
    transports/transport,
    upgrademngrs/upgrade,
    builders,
    protocols/connectivity/autonat/client,
    protocols/connectivity/autonat/server,
    protocols/connectivity/autonat/service,
    protocols/connectivity/relay/client as relayclient,
    protocols/connectivity/relay/relay,
    utils/future,
    utils/ipaddr,
    stream/bufferstream,
    vbuffer,
    nameresolving/nameresolver,
    nameresolving/mockresolver,
    wire,
  ]
import ../../stubs/transportstub
import
  ../../tools/[
    unittest, crypto, bufferstream, futures, switch_builder, multiaddress, stall_server
  ]

proc makeAutonatSwitch(nameResolver: NameResolver = nil): Switch =
  return makeStandardSwitchBuilder(TcpAutoAddress)
    .withAutonat()
    .withNameResolver(nameResolver)
    .build()

proc makeSwitch(): Switch =
  return makeStandardSwitch(TcpAutoAddress)

proc makeAutonatServicePrivate(): Switch =
  var autonatProtocol = new LPProtocol
  autonatProtocol.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    try:
      discard await stream.readLp(1024)
      await stream.writeLp(
        AutonatMsg(
          msgType: Opt.some(MsgType.DialResponse),
          response: Opt.some(
            AutonatDialResponse(
              status: Opt.some(DialError),
              text: Opt.some("dial failed"),
              ma: Opt.none(MultiAddress),
            )
          ),
        ).encode()
      )
    except LPStreamError:
      raiseAssert "Unexpected LPStreamError in autonat private service handler"
    finally:
      await stream.close()
  autonatProtocol.codec = AutonatCodec
  let switch = makeSwitch()
  switch.mount(autonatProtocol)
  switch

proc dialRequest(peerId: PeerId, addrs: seq[MultiAddress]): seq[byte] =
  AutonatMsg(
    msgType: Opt.some(MsgType.Dial),
    dial: Opt.some(
      AutonatDial(
        peerInfo: Opt.some(AutonatPeerInfo(id: Opt.some(peerId), addrs: addrs))
      )
    ),
  ).encode()

type RelayCase = object
  name: string
  addrs: seq[MultiAddress]
  expected: seq[MultiAddress]

proc dialResponse(
    autonat: Autonat, peerId: PeerId, observed: MultiAddress, addrs: seq[MultiAddress]
): Future[AutonatDialResponse] {.async.} =
  let stream = ReplyStream.new()
  stream.peerId = peerId
  stream.observedAddr = Opt.some(observed)

  var request = initVBuffer()
  request.writeSeq(dialRequest(peerId, addrs))
  request.finish()

  let handled = autonat.handler(stream, AutonatCodec)
  try:
    await stream.pushData(request.buffer)
    AutonatMsg.decode(await stream.replies.readLp(1024)).get().response.get()
  finally:
    await noCancel(stream.close())
    await noCancel(handled)
    await noCancel(stream.replies.close())

type RecordingClient = ref object of AutonatClient
  ## Answers that this node is reachable, and records the peers that it asks.
  asked: seq[PeerId]
  expected: int
  finished: Future[void]

method dialMe(
    self: RecordingClient,
    switch: Switch,
    pid: PeerId,
    addrs: seq[MultiAddress] = newSeq[MultiAddress](),
): Future[MultiAddress] {.
    async: (raises: [AutonatError, AutonatUnreachableError, CancelledError])
.} =
  self.asked.add(pid)
  if self.asked.len == self.expected:
    self.finished.complete()
  ma("/ip4/1.2.3.4/tcp/1")

proc askedPeers(
    switch: Switch,
    count: int,
    skipLanPeers = true,
    groupByIp = true,
    skipRelayedPeers = true,
): Future[seq[PeerId]] {.async.} =
  ## The first `count` peers that the scheduled checks of a service ask.
  let
    client = RecordingClient(expected: count, finished: newFuture[void]())
    service = AutonatService.new(
      client,
      rng(),
      scheduleInterval = Opt.some(1.milliseconds),
      askNewConnectedPeers = false,
      skipLanPeers = skipLanPeers,
      groupByIp = groupByIp,
      skipRelayedPeers = skipRelayedPeers,
    )
  await service.start(switch)
  await client.finished
  await service.stop(switch)
  client.asked[0 ..< count]

proc setRemoteAddr(switch, peer: Switch, address: string) =
  ## Puts the peer at `address`, as the outgoing connection shows it.
  switch.connManager.selectMuxer(peer.peerId, Direction.Out).connection.observedAddr =
    Opt.some(ma(address))

type SlowCancelTransport = ref object of Transport
  ## Its dials never connect, and a cancelled dial ends only after `release`.
  dials: int
  cancelling: Future[void]
  release: Future[void].Raising([CancelledError])

method handles(self: SlowCancelTransport, address: MultiAddress): bool {.raises: [].} =
  true

method dial(
    self: SlowCancelTransport,
    hostname: string,
    address: MultiAddress,
    peerId: Opt[PeerId] = Opt.none(PeerId),
    dir: Direction = Direction.Out,
): Future[RawConn] {.async: (raises: [transport.TransportError, CancelledError]).} =
  self.dials.inc()
  try:
    await Future[void].Raising([CancelledError]).init("a dial that never connects")
  except CancelledError as exc:
    self.cancelling.completeOnce()
    await noCancel self.release
    raise exc

suite "Autonat":
  teardown:
    checkTrackers()

  asyncTest "dialMe returns public address":
    let
      src = makeSwitch()
      dst = makeAutonatSwitch()
    await src.start()
    await dst.start()

    await src.connect(dst)
    let maddr = await AutonatClient.new().dialMe(src, dst.peerId, dst.peerAddrs)
    check maddr in src.peerAddrs
    await allFutures(src.stop(), dst.stop())

  asyncTest "QUIC dial back uses a new port of the server":
    let
      stallServer = startQuicStallServer()
      dst = makeStandardSwitch(QuicAutoAddress)
      autonat = Autonat.new(dst, dialTimeout = 200.milliseconds)
    await dst.start()
    defer:
      await allFutures(dst.stop(), stallServer.stop())

    let
      listenPort = initTAddress(dst.peerAddrs[0]).get().port
      response = await autonat.dialResponse(
        PeerId.random(), stallServer.address, @[stallServer.address]
      )
    check:
      response.status == Opt.some(ResponseStatus.DialError)
      stallServer.dialers.len > 0
      not stallServer.dialers.anyIt(it.port == listenPort)

  asyncTest "dialMe handles dial error msg":
    let
      src = makeSwitch()
      dst = makeAutonatServicePrivate()

    await src.start()
    await dst.start()

    await src.connect(dst)
    expect AutonatUnreachableError:
      discard await AutonatClient.new().dialMe(src, dst.peerId, dst.peerAddrs)
    await allFutures(src.stop(), dst.stop())

  asyncTest "Timeout is triggered in autonat handle":
    let
      src = makeSwitch()
      dst = makeSwitch()
      autonat = Autonat.new(dst, dialTimeout = 1.seconds)
      doesNothingListener = TcpTransport.new(upgrade = Upgrade())

    dst.mount(autonat)
    await src.start()
    await dst.start()
    await doesNothingListener.start(@[TcpWildcardAddress])

    await src.connect(dst)
    let stream = await src.dial(dst.peerId, @[AutonatCodec])
    # we ask to be dialed in the does nothing listener instead
    await stream.writeLp(dialRequest(src.peerId, doesNothingListener.addrs))
    let response = AutonatMsg.decode(await stream.readLp(1024)).get().response.get()
    check:
      response.status == DialError
      response.text == "Dial timeout"
      response.ma.isNone()
    await allFutures(doesNothingListener.stop(), src.stop(), dst.stop())

  test "Default stream limits admit one stream per peer and eight in total":
    let
      autonat = Autonat.new(nil)
      peers = PeerId.random(DefaultMaxIncomingStreamsTotal) # Count, not RNG. #nolint
      extraPeer = PeerId.random()

    for peer in peers:
      check autonat.reserveIncoming(peer)
    check:
      not autonat.reserveIncoming(peers[0]) # per peer limit
      not autonat.reserveIncoming(extraPeer) # total limit

    autonat.releaseIncoming(peers[0])
    check autonat.reserveIncoming(extraPeer)

  test "A semaphore above the default raises the total stream limit to match":
    const semSize = DefaultMaxIncomingStreamsTotal * 2
    let
      autonat = Autonat.new(nil, semSize = semSize)
      peers = PeerId.random(semSize) # Integer count, not an RNG. #nolint

    for peer in peers:
      check autonat.reserveIncoming(peer)
    check not autonat.reserveIncoming(PeerId.random()) # total limit

  asyncTest "Dial is refused when no dial permit is free":
    let autonat = Autonat.new(nil, semSize = 1)
    privateAccess(Autonat)
    check autonat.sem.tryAcquire()

    let response =
      await autonat.dialResponse(PeerId.random(), ma("/ip4/1.2.3.4/tcp/4040"), @[])
    check:
      response.status == DialRefused
      response.text == "Too many concurrent dials"
      response.ma.isNone()

  asyncTest "A dial permit is free only after the cancelled dials end":
    let
      transport = SlowCancelTransport(
        cancelling: newFuture[void](),
        release: Future[void].Raising([CancelledError]).init("cancelled dials end"),
      )
      switch = SwitchBuilder
        .new()
        .withRng(rng())
        .withNoise()
        .withMplex()
        .withTransport(
          proc(config: TransportConfig): Transport =
            transport
        )
        .build()
      autonat = Autonat.new(switch, semSize = 1, dialTimeout = 50.milliseconds)
      observed = ma("/ip4/1.2.3.4/tcp/4040")
      # One request can start eight dials, and the observed address is one of them.
      addrs = (0 ..< 20).mapIt(ma("/ip4/1.2.3.4/tcp/" & $(5000 + it)))
    privateAccess(Autonat)

    let timedOut = autonat.dialResponse(PeerId.random(), observed, addrs)
    await transport.cancelling
    let refused = await autonat.dialResponse(PeerId.random(), observed, @[])
    check:
      transport.dials == 8
      refused.status == DialRefused
      refused.text == "Too many concurrent dials"

    transport.release.complete()
    check:
      (await timedOut).text == "Dial timeout"
      autonat.sem.tryAcquire()

  test "A network group is one IPv4 address or one IPv6 /56 network":
    proc group(ip: string): string =
      parseIpAddress(ip).networkGroup()

    check:
      group("8.8.8.8") == group("::ffff:8.8.8.8")
      group("8.8.8.8") != group("8.8.8.9")
      group("2606:4700::1") == group("2606:4700:0:ff::1")
      group("2606:4700::1") != group("2606:4700:0:100::1")

  asyncTest "The service takes one answer from each public IP in one check":
    let
      switch = makeSwitch()
      peers = (0 ..< 5).mapIt(makeSwitch())
      # The first four peers are at one IP. A different port is not a different IP.
      remotes = [
        "/ip4/8.8.8.8/tcp/1", "/ip4/8.8.8.8/tcp/2", "/ip6/::ffff:8.8.8.8/tcp/3",
        "/ip4/8.8.8.8/udp/4/quic-v1", "/ip4/9.9.9.9/tcp/1",
      ]
    await allFuturesRaising((switch & peers).mapIt(it.start()))
    defer:
      await allFuturesRaising((switch & peers).mapIt(it.stop()))
    for i, peer in peers:
      await switch.connect(peer)
      switch.setRemoteAddr(peer, remotes[i])

    # Each check asks one peer of each IP, so each pair of requests is one check.
    const Checks = 10
    let asked = await switch.askedPeers(2 * Checks)
    for i in 0 ..< Checks:
      check asked[2 * i .. 2 * i + 1].countIt(it == peers[4].peerId) == 1

    # Without the groups, the first check asks all the peers.
    let ungrouped = await switch.askedPeers(peers.len, groupByIp = false)
    check ungrouped.toHashSet() == peers.mapIt(it.peerId).toHashSet()

  asyncTest "Peers at a loopback address have one vote each":
    let
      switch = makeSwitch()
      peers = (0 ..< 3).mapIt(makeSwitch())
    await allFuturesRaising((switch & peers).mapIt(it.start()))
    defer:
      await allFuturesRaising((switch & peers).mapIt(it.stop()))
    for peer in peers:
      await switch.connect(peer)

    let asked = await switch.askedPeers(peers.len)
    check asked.toHashSet() == peers.mapIt(it.peerId).toHashSet()

  asyncTest "The service does not ask a peer in the local network":
    let
      switch = makeSwitch()
      lanPeer = makeSwitch()
      publicPeer = makeSwitch()
      all = @[switch, lanPeer, publicPeer]
    await allFuturesRaising(all.mapIt(it.start()))
    defer:
      await allFuturesRaising(all.mapIt(it.stop()))
    await switch.connect(lanPeer)
    await switch.connect(publicPeer)
    switch.addressManager.setBoundAddrs(@[ma("/ip4/0.0.0.0/tcp/4001")])
    switch.setRemoteAddr(lanPeer, "/ip4/192.168.1.5/tcp/4001")
    switch.setRemoteAddr(publicPeer, "/ip4/8.8.8.8/tcp/4001")

    check (await switch.askedPeers(5)).allIt(it == publicPeer.peerId)
    let unfiltered = await switch.askedPeers(2, skipLanPeers = false)
    check unfiltered.toHashSet() == toHashSet([lanPeer.peerId, publicPeer.peerId])

  asyncTest "The service does not ask a peer that it reaches through a relay":
    proc makeRelaySwitch(relay: Relay): Switch =
      makeStandardSwitchBuilder(TcpAutoAddress).withCircuitRelay(relay).build()

    let
      peerClient = RelayClient.new()
      relaySwitch = makeRelaySwitch(Relay.new())
      switch = makeRelaySwitch(RelayClient.new())
      peer = makeRelaySwitch(peerClient)
      all = @[relaySwitch, switch, peer]
    await allFuturesRaising(all.mapIt(it.start()))
    defer:
      await allFuturesRaising(all.mapIt(it.stop()))
    await peer.connect(relaySwitch)
    discard await peerClient.reserve(relaySwitch.peerId, relaySwitch.peerAddrs)
    let circuit =
      ma($relaySwitch.peerAddrs[0] & "/p2p/" & $relaySwitch.peerId & "/p2p-circuit")
    await switch.connect(relaySwitch)
    await switch.connect(peer.peerId, @[circuit])

    check (await switch.askedPeers(5)).allIt(it == relaySwitch.peerId)
    let unfiltered = await switch.askedPeers(2, skipRelayedPeers = false)
    check unfiltered.toHashSet() == toHashSet([relaySwitch.peerId, peer.peerId])

  asyncTest "Dial skips relayed addresses and dials only the non-relayed ones":
    let
      observed = ma("/ip4/1.2.3.4/tcp/4040")
      relaySuffix = "/p2p/" & $PeerId.random() & "/p2p-circuit"
      relayedOtherIp = ma("/ip4/5.6.7.8/tcp/4041" & relaySuffix)
      relayedSameIp = ma("/ip4/1.2.3.4/tcp/4041" & relaySuffix)
      directOtherIp = ma("/ip4/5.6.7.8/tcp/4042")
      directSameIp = ma("/ip4/1.2.3.4/tcp/4043")
      rewrittenDirect = ma("/ip4/1.2.3.4/tcp/4042")

    for c in [
      RelayCase(
        name: "relayed address with another ip",
        addrs: @[relayedOtherIp],
        expected: @[observed],
      ),
      RelayCase(
        name: "relayed address with the observed ip",
        addrs: @[relayedSameIp],
        expected: @[observed],
      ),
      RelayCase(
        name: "relayed and direct address with another ip",
        addrs: @[relayedSameIp, directOtherIp],
        expected: @[observed, rewrittenDirect],
      ),
      RelayCase(
        name: "relayed and direct address with the observed ip",
        addrs: @[relayedOtherIp, directSameIp],
        expected: @[observed, directSameIp],
      ),
    ]:
      checkpoint c.name
      let
        transport = FailingDialTransport.new(Upgrade(), rng(), handlesAny = true)
        switch = SwitchBuilder
          .new()
          .withRng(rng())
          .withNoise()
          .withMplex()
          .withTransport(
            proc(config: TransportConfig): Transport =
              transport
          )
          .build()

      let response =
        await Autonat.new(switch).dialResponse(PeerId.random(), observed, c.addrs)
      check:
        response.status == DialError
        response.text == "All dial attempts failed"
        len(transport.dialedAddrs) == len(c.expected)
        toHashSet(transport.dialedAddrs) == toHashSet(c.expected)

  asyncTest "Message without type is handled as Dial":
    let
      src = makeSwitch()
      dst = makeSwitch()
      autonat = Autonat.new(dst, dialTimeout = 1.seconds)
      doesNothingListener = TcpTransport.new(upgrade = Upgrade())

    dst.mount(autonat)
    await src.start()
    await dst.start()
    await doesNothingListener.start(@[TcpWildcardAddress])

    await src.connect(dst)
    let stream = await src.dial(dst.peerId, @[AutonatCodec])
    let buffer = AutonatMsg(
      dial: Opt.some(
        AutonatDial(
          peerInfo: Opt.some(
            AutonatPeerInfo(id: Opt.some(src.peerId), addrs: doesNothingListener.addrs)
          )
        )
      )
    ).encode()
    await stream.writeLp(buffer)
    # the server replies instead of erroring out on the absent type
    let response = AutonatMsg.decode(await stream.readLp(1024)).get().response.get()
    check response.status == DialError
    await allFutures(doesNothingListener.stop(), src.stop(), dst.stop())

  asyncTest "dialMe dials dns and returns public address":
    let
      src = makeSwitch()
      dst = makeAutonatSwitch(nameResolver = MockResolver.default())

    await src.start()
    await dst.start()

    let testAddr = ma("/dns4/localhost/") & dst.peerAddrs[0][1].tryGet()

    await src.connect(dst)
    let maddr = await AutonatClient.new().dialMe(src, dst.peerId, @[testAddr])

    check maddr in src.peerAddrs
    await allFutures(src.stop(), dst.stop())
