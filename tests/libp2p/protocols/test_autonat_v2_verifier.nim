# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/algorithm
import chronos
import
  ../../../libp2p/[
    address_manager,
    connmanager,
    multiaddress,
    switch,
    protocols/connectivity/autonatv2/mockclient,
    protocols/connectivity/autonatv2/types,
    protocols/connectivity/autonatv2/utils,
    protocols/connectivity/autonatv2/verifier,
  ]
import ../../tools/[unittest, futures, switch_builder, multiaddress]

type
  VerifierClientMock = ref object of AutonatV2ClientMock
    peers: seq[PeerId]
    verdicts: seq[NetworkReachability]
    onDial: proc() {.gcsafe, raises: [].}

  VerifierPair = object
    switch: Switch
    peer: Switch
    client: VerifierClientMock
    verifier: AutonatV2Verifier

method sendDialRequest(
    self: VerifierClientMock, pid: PeerId, testAddrs: seq[MultiAddress]
): Future[AutonatV2Response] {.
    async: (raises: [AutonatV2Error, CancelledError, DialFailedError, LPStreamError])
.} =
  self.peers.add(pid)
  var response =
    await procCall AutonatV2ClientMock(self).sendDialRequest(pid, testAddrs)
  if self.verdicts.len > 0:
    response.reachability = self.verdicts[0]
    self.verdicts.delete(0)
  if self.onDial != nil:
    self.onDial()
  response

proc makeClient(
    reachability: NetworkReachability, expectedDials: int
): VerifierClientMock =
  VerifierClientMock.new(
    AutonatV2Response(
      reachability: reachability,
      dialResp: DialResponse(
        status: ResponseStatus.Ok,
        dialStatus: Opt.some(DialStatus.Ok),
        addrIdx: Opt.some(0.AddrIdx),
      ),
    ),
    expectedDials = expectedDials,
  )

proc makeDefaultPair(
    reachability: NetworkReachability, expectedDials = 1, address: MultiAddress
): VerifierPair {.raises: [LPError].} =
  ## A pair whose verifier has the default options.
  let
    switch = makeStandardSwitch(address)
    client = makeClient(reachability, expectedDials)
  VerifierPair(
    switch: switch,
    peer: makeStandardSwitchBuilder(address).withAutonatV2Server().build(),
    client: client,
    verifier: AutonatV2Verifier.new(switch, client),
  )

proc makePair(
    reachability: NetworkReachability,
    expectedDials = 1,
    negativeQuorum: Positive = DefaultNegativeQuorum,
    address = ma("/memorytransport/*"),
    skipPinholePeers = true,
    skipLanPeers = true,
): VerifierPair {.raises: [LPError].} =
  let
    switch = makeStandardSwitch(address)
    client = makeClient(reachability, expectedDials)
  VerifierPair(
    switch: switch,
    peer: makeStandardSwitchBuilder(address).withAutonatV2Server().build(),
    client: client,
    verifier: AutonatV2Verifier.new(
      switch,
      client,
      negativeQuorum = negativeQuorum,
      skipPinholePeers = skipPinholePeers,
      skipLanPeers = skipLanPeers,
    ),
  )

proc start(self: VerifierPair) {.async.} =
  await allFutures(self.switch.start(), self.peer.start())

proc stop(self: VerifierPair) {.async.} =
  await allFutures(self.switch.stop(), self.peer.stop())

proc dialPeer(self: VerifierPair) {.async.} =
  await self.switch.connect(self.peer)

proc asksPeer(self: VerifierPair, address: MultiAddress): Future[bool] {.async.} =
  ## True when a check of `address` asks the peer.
  let dials = self.client.dials
  let state = await self.verifier.verify(address)
  check state.isSome() == (self.client.dials > dials)
  state.isSome()

proc setRemoteAddr(self: VerifierPair, dir: Direction, address: Opt[MultiAddress]) =
  ## Puts the peer at `address`, as the connection in the direction `dir` shows it.
  let muxer = self.switch.connManager.selectMuxer(self.peer.peerId, dir)
  muxer.connection.observedAddr = address

suite "AutonatV2 verifier":
  teardown:
    checkTrackers()

  asyncTest "an address the peer dials back is confirmed":
    let
      pair = makePair(Reachable, expectedDials = 2)
      addresses = @[ma("/ip4/1.2.3.4/tcp/1"), ma("/ip4/5.6.7.8/tcp/1")]

    await pair.start()
    defer:
      await pair.stop()
    await pair.dialPeer()

    check:
      (await pair.verifier.verify(addresses[0])) == AddrState.Confirmed
      (await pair.verifier.verify(addresses[1])) == AddrState.Confirmed

      # one request per address, each carrying that address alone
      pair.client.allTestAddrs == @[@[addresses[0]], @[addresses[1]]]

  asyncTest "a peer which dialed us is not asked":
    let pair = makePair(Reachable)

    await pair.start()
    defer:
      await pair.stop()
    await pair.peer.connect(pair.switch)

    check:
      (await pair.verifier.verify(ma("/ip4/1.2.3.4/tcp/1"))).isNone()
      pair.client.dials == 0

  asyncTest "a peer which dialed us is not asked when we dialed it too":
    let pair = makePair(Reachable)

    await pair.start()
    defer:
      await pair.stop()
    await pair.peer.connect(pair.switch)
    await pair.switch.connect(
      pair.peer.peerId, pair.peer.peerAddrs, reuseConnection = false
    )

    check:
      pair.switch.connectedPeers(Direction.Out) == @[pair.peer.peerId]
      (await pair.verifier.verify(ma("/ip4/1.2.3.4/tcp/1"))).isNone()
      pair.client.dials == 0

  asyncTest "a peer without the AutoNAT server is not asked":
    let
      pair = makePair(Reachable)
      peerWithoutServer = makeStandardSwitch(ma("/memorytransport/*"))

    await allFutures(pair.start(), peerWithoutServer.start())
    defer:
      await allFutures(pair.stop(), peerWithoutServer.stop())
    await pair.switch.connect(peerWithoutServer)

    check:
      (await pair.verifier.verify(ma("/ip4/1.2.3.4/tcp/1"))).isNone()
      pair.client.dials == 0

  asyncTest "a peer with an open QUIC connection is not asked about a QUIC address":
    let pair = makePair(Reachable, address = QuicAutoAddress)
    await pair.start()
    defer:
      await pair.stop()
    await pair.dialPeer()

    let
      asksQuicV1 = await pair.asksPeer(ma("/ip4/1.2.3.4/udp/1/quic-v1"))
      asksQuic = await pair.asksPeer(ma("/dns4/example.com/udp/1/quic"))
      asksTcp = await pair.asksPeer(ma("/ip4/1.2.3.4/tcp/1"))
    check:
      not asksQuicV1
      not asksQuic
      asksTcp

  asyncTest "a peer dialed from the TCP listen port is not asked about a TCP address":
    for (reachability, fromListenPort) in [(Unknown, false), (NotReachable, true)]:
      let pair = makePair(Reachable, expectedDials = 3, address = TcpAutoAddress)
      await pair.start()
      defer:
        await pair.stop()
      # TCP dials from its listen port while the node is not reachable
      pair.switch.transports[0].networkReachability = reachability
      await pair.dialPeer()

      let
        asksTcp = await pair.asksPeer(ma("/ip4/1.2.3.4/tcp/1"))
        asksWs = await pair.asksPeer(ma("/ip4/1.2.3.4/tcp/1/ws"))
        asksQuic = await pair.asksPeer(ma("/ip4/1.2.3.4/udp/1/quic-v1"))
      check:
        asksTcp == not fromListenPort
        asksWs == not fromListenPort
        asksQuic

  asyncTest "by default a peer with a pinhole is asked when there is no other peer":
    for (address, testAddr) in [
      (QuicAutoAddress, ma("/ip4/1.2.3.4/udp/1/quic-v1")),
      (TcpAutoAddress, ma("/ip4/1.2.3.4/tcp/1")),
    ]:
      checkpoint $testAddr
      let pair = makeDefaultPair(Reachable, address = address)
      await pair.start()
      defer:
        await pair.stop()
      pair.switch.transports[0].networkReachability = NotReachable
      await pair.dialPeer()
      check:
        pair.switch.hasPinhole(pair.peer.peerId, testAddr)
        (await pair.verifier.verify(testAddr)) == AddrState.Confirmed

  asyncTest "a peer without a pinhole is asked before the peers with one":
    const Rounds = 8
    for strict in [false, true]:
      checkpoint "skipPinholePeers " & $strict
      let
        asksPerRound = if strict: 1 else: 3
        dials = Rounds * asksPerRound
        pair =
          if strict:
            makePair(
              NotReachable,
              expectedDials = dials,
              address = TcpAutoAddress,
              skipPinholePeers = true,
            )
          else:
            makeDefaultPair(
              NotReachable, expectedDials = dials, address = TcpAutoAddress
            )
        second = makeStandardSwitchBuilder(TcpAutoAddress).withAutonatV2Server().build()
        direct = makeStandardSwitchBuilder(TcpAutoAddress).withAutonatV2Server().build()
      await allFuturesRaising(pair.start(), second.start(), direct.start())
      defer:
        await allFuturesRaising(pair.stop(), second.stop(), direct.stop())

      # TCP dials from its listen port while the node is not reachable
      pair.switch.transports[0].networkReachability = NotReachable
      await pair.dialPeer()
      await pair.switch.connect(second)
      pair.switch.transports[0].networkReachability = Unknown
      await pair.switch.connect(direct)

      # The peers with a pinhole have a random order, so one round proves little.
      for _ in 0 ..< Rounds:
        pair.client.peers.setLen(0)
        let state = await pair.verifier.verify(ma("/ip4/1.2.3.4/tcp/1"))
        check:
          pair.client.peers.len == asksPerRound
          pair.client.peers[0] == direct.peerId
          state.isSome() == not strict

  asyncTest "a peer dialed at an address without a public IP is not asked":
    let
      pair = makePair(Reachable)
      wildcard = @[ma("/ip4/0.0.0.0/tcp/4001")]
      loopback = @[ma("/ip4/127.0.0.1/tcp/4001"), ma("/ip6/::1/tcp/4001")]
      lan = loopback & @[ma("/ip4/192.168.1.2/tcp/4001")]
    await pair.start()
    defer:
      await pair.stop()
    await pair.dialPeer()

    for (boundAddrs, remote, asked) in [
      (wildcard, "/ip4/192.168.1.5/tcp/4001", false),
      (wildcard, "/ip4/127.0.0.1/tcp/4001", false),
      (wildcard, "/ip4/100.64.0.5/udp/4001/quic-v1", false),
      (wildcard, "/ip6/fd00::5/tcp/4001", false),
      (wildcard, "/ip6/::ffff:192.168.1.5/tcp/4001", false),
      (wildcard, "/ip6/::ffff:8.8.8.8/tcp/4001", true),
      (wildcard, "/ip4/8.8.8.8/tcp/4001", true),
      (wildcard, "/memorytransport/peer", false),
      (wildcard, "", false),
      (lan, "/ip4/192.168.1.5/tcp/4001", false),
      (loopback, "/ip4/192.168.1.5/tcp/4001", true),
    ]:
      checkpoint "listens on " & $boundAddrs & ", peer at " & remote
      pair.switch.addressManager.setBoundAddrs(boundAddrs)
      pair.setRemoteAddr(
        Direction.Out,
        if remote.len > 0:
          Opt.some(ma(remote))
        else:
          Opt.none(MultiAddress),
      )
      let asks = await pair.asksPeer(ma("/ip4/1.2.3.4/tcp/1"))
      check asks == asked

  asyncTest "a peer in the local network is skipped unless skipLanPeers is false":
    let pair = makePair(Reachable)
    await pair.start()
    defer:
      await pair.stop()
    await pair.dialPeer()
    pair.switch.addressManager.setBoundAddrs(@[ma("/ip4/0.0.0.0/tcp/4001")])
    pair.setRemoteAddr(Direction.Out, Opt.some(ma("/ip4/192.168.1.5/tcp/4001")))

    let
      asksPublic = await pair.asksPeer(ma("/ip4/1.2.3.4/tcp/1"))
      asksPrivate = await pair.asksPeer(ma("/ip4/192.168.1.2/tcp/1"))
    check:
      not asksPublic
      not asksPrivate

    let lanPair = makePair(Reachable, skipLanPeers = false)
    await lanPair.start()
    defer:
      await lanPair.stop()
    await lanPair.dialPeer()
    lanPair.switch.addressManager.setBoundAddrs(@[ma("/ip4/0.0.0.0/tcp/4001")])
    lanPair.setRemoteAddr(Direction.Out, Opt.some(ma("/ip4/192.168.1.5/tcp/4001")))
    check await lanPair.asksPeer(ma("/ip4/192.168.1.2/tcp/1"))

  asyncTest "a node without a bound address finds a peer in its local network":
    let pair = makePair(Reachable)
    await pair.start()
    defer:
      await pair.stop()
    await pair.dialPeer()
    pair.switch.addressManager.setBoundAddrs(@[])

    for (remote, local) in [
      ("/ip4/192.168.1.5/tcp/4001", true),
      ("/ip6/::ffff:192.168.1.5/tcp/4001", true),
      ("/ip4/224.0.0.1/tcp/4001", true),
      ("/ip4/240.0.0.1/tcp/4001", true),
      ("/ip6/ff0e::1/tcp/4001", true),
      ("/ip6/fec0::1/tcp/4001", true),
      ("/ip6/2002:c0a8:105::1/tcp/4001", true),
      ("/ip6/64:ff9b::c0a8:105/tcp/4001", true),
      ("/ip6/::808:808/tcp/4001", true),
      ("/ip4/8.8.8.8/tcp/4001", false),
      ("/ip6/::ffff:8.8.8.8/tcp/4001", false),
      ("/ip6/2606:4700::1/tcp/4001", false),
    ]:
      checkpoint remote
      pair.setRemoteAddr(Direction.Out, Opt.some(ma(remote)))
      check pair.switch.isInLocalNetwork(pair.peer.peerId) == local

  asyncTest "only the address that this node dialed shows a local network":
    let
      pair = makePair(Reachable)
      publicAddr = Opt.some(ma("/ip4/8.8.8.8/tcp/4001"))
      privateAddr = Opt.some(ma("/ip4/172.17.0.1/tcp/4001"))
    await pair.start()
    defer:
      await pair.stop()
    pair.switch.addressManager.setBoundAddrs(@[ma("/ip4/0.0.0.0/tcp/4001")])

    await pair.peer.connect(pair.switch)
    pair.setRemoteAddr(Direction.In, privateAddr)
    check not pair.switch.isInLocalNetwork(pair.peer.peerId)

    await pair.switch.connect(
      pair.peer.peerId, pair.peer.peerAddrs, reuseConnection = false
    )
    pair.setRemoteAddr(Direction.Out, publicAddr)
    check not pair.switch.isInLocalNetwork(pair.peer.peerId)

    pair.setRemoteAddr(Direction.In, publicAddr)
    pair.setRemoteAddr(Direction.Out, privateAddr)
    check pair.switch.isInLocalNetwork(pair.peer.peerId)

  asyncTest "a negative quorum requires three distinct conclusive replies":
    let
      pair = makePair(NotReachable, expectedDials = 12)
      address = ma("/ip4/1.2.3.4/tcp/1")
    let second =
      makeStandardSwitchBuilder(ma("/memorytransport/*")).withAutonatV2Server().build()
    let third =
      makeStandardSwitchBuilder(ma("/memorytransport/*")).withAutonatV2Server().build()
    defer:
      await allFuturesRaising(pair.stop(), second.stop(), third.stop())
    await allFuturesRaising(pair.start(), second.start(), third.start())
    await pair.dialPeer()
    check (await pair.verifier.verify(address)).isNone()
    check pair.client.peers == @[pair.peer.peerId]

    pair.client.peers.setLen(0)
    await pair.switch.connect(second)
    check (await pair.verifier.verify(address)).isNone()
    check:
      pair.client.peers.len == 2
      pair.client.peers[0] != pair.client.peers[1]

    await pair.switch.connect(third)
    for (verdicts, expected) in [
      (@[NotReachable, NotReachable, NotReachable], Opt.some(AddrState.Unreachable)),
      (@[NotReachable, Unknown, NotReachable], Opt.none(AddrState)),
      (@[NotReachable, NotReachable, Reachable], Opt.some(AddrState.Confirmed)),
    ]:
      pair.client.peers.setLen(0)
      pair.client.verdicts = verdicts
      check (await pair.verifier.verify(address)) == expected
      check pair.client.peers.sorted(cmp) ==
        @[pair.peer.peerId, second.peerId, third.peerId].sorted(cmp)
    check:
      pair.client.dials == 12
      pair.client.finished.finished()

  asyncTest "incoming capacity exhausted after a reply stops verification":
    let
      pair = makePair(NotReachable)
      second = makeStandardSwitchBuilder(ma("/memorytransport/*"))
        .withAutonatV2Server()
        .build()
      third = makeStandardSwitchBuilder(ma("/memorytransport/*"))
        .withAutonatV2Server()
        .build()
    var slots: seq[ConnectionSlot]
    defer:
      for slot in slots:
        slot.release()
      await allFuturesRaising(pair.stop(), second.stop(), third.stop())
    await allFuturesRaising(pair.start(), second.start(), third.start())
    await pair.dialPeer()
    await pair.switch.connect(second)
    await pair.switch.connect(third)

    pair.client.onDial = proc() =
      while pair.switch.connManager.availableSlots(In) > 0:
        slots.add(pair.switch.connManager.tryGetIncomingSlot().get())

    check:
      (await pair.verifier.verify(ma("/ip4/1.2.3.4/tcp/1"))).isNone()
      pair.client.dials == 1

  asyncTest "the negative quorum is configurable":
    let
      pair = makePair(NotReachable, expectedDials = 3, negativeQuorum = 2)
      second = makeStandardSwitchBuilder(ma("/memorytransport/*"))
        .withAutonatV2Server()
        .build()
      address = ma("/ip4/1.2.3.4/tcp/1")
    defer:
      await allFuturesRaising(pair.stop(), second.stop())
    await allFuturesRaising(pair.start(), second.start())
    await pair.dialPeer()

    check (await pair.verifier.verify(address)).isNone()
    check pair.client.dials == 1

    pair.client.peers.setLen(0)
    await pair.switch.connect(second)
    check:
      (await pair.verifier.verify(address)) == AddrState.Unreachable
      pair.client.peers.len == 2
      pair.client.peers[0] != pair.client.peers[1]
      pair.client.dials == 3
