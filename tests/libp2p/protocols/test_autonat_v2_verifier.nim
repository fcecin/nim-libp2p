# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[algorithm, sequtils, tables]
import chronos
import
  ../../../libp2p/[
    address_manager,
    connmanager,
    multiaddress,
    switch,
    muxers/muxer,
    protocols/connectivity/autonatv2/client,
    protocols/connectivity/autonatv2/mockclient,
    protocols/connectivity/autonatv2/server,
    protocols/connectivity/autonatv2/types,
    protocols/connectivity/autonatv2/utils,
    protocols/connectivity/autonatv2/verifier,
  ]
import ../../tools/[unittest, crypto, futures, lifecycle, switch_builder, multiaddress]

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

  VoterClientMock = ref object of AutonatV2Client
    replies: Table[PeerId, NetworkReachability] ## a voter without a reply is silent
    newReply: AsyncEvent
    newRequest: AsyncEvent
    failing: seq[PeerId] ## the request to these voters fails
    refusing: seq[PeerId] ## these voters reply with `EDialRefused`
    cancelGate: AsyncEvent ## when set, a cancelled request ends after it fires
    asked: seq[PeerId]
    open: seq[PeerId] ## the requests which wait for their reply
    mostOpen: int

  VoterNetwork = object
    switch: Switch ## dialed each voter
    voters: seq[Switch]
    client: VoterClientMock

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

method sendDialRequest(
    self: VoterClientMock, pid: PeerId, testAddrs: seq[MultiAddress]
): Future[AutonatV2Response] {.
    async: (raises: [AutonatV2Error, CancelledError, DialFailedError, LPStreamError])
.} =
  self.asked.add(pid)
  self.open.add(pid)
  self.mostOpen = max(self.mostOpen, self.open.len)
  self.newRequest.fire()
  self.newRequest.clear()
  defer:
    self.open.keepItIf(it != pid)

  if pid in self.failing:
    raise newException(AutonatV2Error, "request failed")
  if pid in self.refusing:
    return
      DialResponse(status: ResponseStatus.EDialRefused).asAutonatV2Response(testAddrs)
  try:
    while pid notin self.replies:
      await self.newReply.wait()
  except CancelledError as e:
    if not self.cancelGate.isNil():
      await noCancel self.cancelGate.wait()
    raise e
  AutonatV2Response(reachability: self.replies.getOrDefault(pid))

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

proc startVoters(count: int): Future[VoterNetwork] {.async.} =
  let network = VoterNetwork(
    switch: makeStandardSwitch(ma("/memorytransport/*")),
    voters: newSeqWith(
      count,
      makeStandardSwitchBuilder(ma("/memorytransport/*")).withAutonatV2Server().build(),
    ),
    client: VoterClientMock(newReply: newAsyncEvent(), newRequest: newAsyncEvent()),
  )
  await startNodes(network.voters & network.switch)
  for voter in network.voters:
    await network.switch.connect(voter)
  network

proc stop(self: VoterNetwork) {.async.} =
  await stopNodes(self.voters & self.switch)

proc makeVerifier(
    self: VoterNetwork,
    negativeQuorum, positiveQuorum: Positive,
    groupByIp = true,
    skipLanPeers = true,
): AutonatV2Verifier =
  AutonatV2Verifier.new(
    self.switch,
    self.client,
    negativeQuorum = negativeQuorum,
    positiveQuorum = positiveQuorum,
    groupByIp = groupByIp,
    skipLanPeers = skipLanPeers,
  )

proc makeVerifier(
    self: VoterNetwork, quorum: Positive, groupByIp = true, skipLanPeers = true
): AutonatV2Verifier =
  self.makeVerifier(quorum, quorum, groupByIp, skipLanPeers)

proc waitForRequests(self: VoterNetwork, count: int) {.async.} =
  ## Returns when `count` requests were sent since the ballot started.
  while self.client.asked.len < count:
    await self.client.newRequest.wait()

proc reply(self: VoterNetwork, voter: PeerId, reply: NetworkReachability) =
  self.client.replies[voter] = reply
  self.client.newReply.fire()
  self.client.newReply.clear()

proc reply(self: VoterNetwork, replies: openArray[NetworkReachability]) =
  ## The replies of the first voters. The other voters stay silent.
  for i, reply in replies:
    self.reply(self.voters[i].peerId, reply)

proc startBallot(
    self: VoterNetwork,
    verifier: AutonatV2Verifier,
    replies: openArray[NetworkReachability] = [],
): Future[Opt[AddrState]].Raising([CancelledError]) =
  self.client.replies.clear()
  self.client.asked.setLen(0)
  self.client.mostOpen = 0
  self.reply(replies)
  verifier.verify(ma("/ip4/1.2.3.4/tcp/1"))

proc otherThan(self: VoterNetwork, peers: openArray[PeerId]): seq[PeerId] =
  let excluded = @peers
  self.voters.mapIt(it.peerId).filterIt(it notin excluded)

proc place(self: VoterNetwork, voter: PeerId, address: MultiAddress) =
  ## Makes `address` the one at which the switch dialed the voter.
  for muxer in self.switch.connManager.getConnections(voter).get():
    muxer.connection.observedAddr = Opt.some(address)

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

suite "AutonatV2 verifier quorum":
  const Verdicts =
    [(Reachable, AddrState.Confirmed), (NotReachable, AddrState.Unreachable)]

  teardown:
    checkTrackers()

  asyncTest "peers on one IP cast one vote":
    let
      network = await startVoters(4)
      verifier = network.makeVerifier(quorum = 2)
    defer:
      await network.stop()
    for i, voter in network.voters:
      network.place(voter.peerId, ma("/ip4/8.8.8.8/tcp/" & $(4001 + i)))

    # one vote decides nothing, so no peer gets a request
    for (reply, _) in Verdicts:
      let verdict = await network.startBallot(verifier, newSeqWith(4, reply))
      check:
        verdict.isNone()
        network.client.asked.len == 0

    let elsewhere = network.voters[3].peerId
    network.place(elsewhere, ma("/ip4/1.1.1.1/tcp/4001"))
    for (reply, state) in Verdicts:
      let verdict = await network.startBallot(verifier, newSeqWith(4, reply))
      check:
        verdict == state
        network.client.asked.len == 2
        elsewhere in network.client.asked

    # another peer on the first IP does not replace the vote which is missing
    let verdict =
      await network.startBallot(verifier, [Reachable, Reachable, Reachable, Unknown])
    check:
      verdict.isNone()
      network.client.asked.len == 2

  asyncTest "a public IPv4 address or a public IPv6 /56 is one group":
    let
      network = await startVoters(2)
      verifier = network.makeVerifier(quorum = 2, skipLanPeers = false)
    defer:
      await network.stop()

    for (first, second, groups) in [
      ("/ip4/8.8.8.8/tcp/1", "/ip4/8.8.8.8/udp/2/quic-v1", 1),
      ("/ip4/8.8.8.8/tcp/1", "/ip6/::ffff:8.8.8.8/tcp/1", 1),
      ("/ip4/8.8.8.8/tcp/1", "/ip4/8.8.8.9/tcp/1", 2),
      ("/ip6/2606:4700:0:1::1/tcp/1", "/ip6/2606:4700:0:ff::2/tcp/1", 1),
      ("/ip6/2606:4700:0:1::1/tcp/1", "/ip6/2606:4700:0:101::1/tcp/1", 2),
      # a peer without a public IP is a group of its own
      ("/ip4/127.0.0.1/tcp/1", "/ip4/127.0.0.1/tcp/2", 2),
      ("/ip4/192.168.1.5/tcp/1", "/ip4/192.168.1.5/tcp/2", 2),
      ("/ip6/fd00::1/tcp/1", "/ip6/fd00::2/tcp/1", 2),
    ]:
      checkpoint(first & " and " & second)
      network.place(network.voters[0].peerId, ma(first))
      network.place(network.voters[1].peerId, ma(second))
      let verdict = await network.startBallot(verifier, [Reachable, Reachable])
      check verdict.isSome() == (groups == 2)

  asyncTest "a public IP on any connection of a peer gives its group":
    let
      network = await startVoters(2)
      verifier = network.makeVerifier(quorum = 2)
      first = network.voters[0].peerId
    defer:
      await network.stop()

    # the first connection has no IP, like a relayed one
    await network.switch.connect(network.voters[0], reuseConnection = false)
    let muxers = network.switch.connManager.getConnections(first).get()
    require muxers.len == 2
    muxers[1].connection.observedAddr = Opt.some(ma("/ip4/8.8.8.8/tcp/1"))
    network.place(network.voters[1].peerId, ma("/ip4/8.8.8.8/tcp/2"))

    let verdict = await network.startBallot(verifier, [Reachable, Reachable])
    check:
      verdict.isNone()
      network.client.asked.len == 0

  asyncTest "without the groups each peer on one IP has a vote":
    let
      network = await startVoters(2)
      verifier = network.makeVerifier(quorum = 2, groupByIp = false)
    defer:
      await network.stop()
    for voter in network.voters:
      network.place(voter.peerId, ma("/ip4/8.8.8.8/tcp/1"))

    let verdict = await network.startBallot(verifier, [Reachable, Reachable])
    check verdict == AddrState.Confirmed

  asyncTest "many peer IDs on one IP do not raise the chance of that IP":
    const Rounds = 300
    let
      network = await startVoters(8)
      verifier = network.makeVerifier(quorum = 1)
      crowd = network.voters[0 ..< 6].mapIt(it.peerId)
    defer:
      await network.stop()
    for voter in crowd:
      network.place(voter, ma("/ip4/8.8.8.8/tcp/1"))
    network.place(network.voters[6].peerId, ma("/ip4/1.1.1.1/tcp/1"))
    network.place(network.voters[7].peerId, ma("/ip4/9.9.9.9/tcp/1"))

    var asked: seq[PeerId]
    for _ in 0 ..< Rounds:
      discard await network.startBallot(verifier, newSeqWith(8, Reachable))
      asked.add(network.client.asked)

    check:
      # each round asks one of the three groups
      asked.len == Rounds
      # about 100 rounds with an equal chance for each IP, and 225 for each peer ID
      asked.countIt(it in crowd) < 160
      network.voters.allIt(it.peerId in asked)

  asyncTest "a voter which moves to another IP does not vote again":
    let
      network = await startVoters(2)
      verifier = network.makeVerifier(negativeQuorum = 2, positiveQuorum = 1)
    defer:
      await network.stop()
    network.place(network.voters[0].peerId, ma("/ip4/8.8.8.8/tcp/1"))
    network.place(network.voters[1].peerId, ma("/ip4/1.1.1.1/tcp/1"))

    let voting = network.startBallot(verifier)
    await network.waitForRequests(1)
    let first = network.client.asked[0]
    network.place(first, ma("/ip4/9.9.9.9/tcp/1"))
    network.reply(network.otherThan([first])[0], Unknown)
    network.reply(first, NotReachable)

    let verdict = await voting
    check:
      verdict.isNone()
      network.client.asked == @[first, network.otherThan([first])[0]]

  asyncTest "one reachable reply confirms with one request at the default quorums":
    let
      network = await startVoters(4)
      verifier = network.makeVerifier(negativeQuorum = 3, positiveQuorum = 1)
    defer:
      await network.stop()

    let voting = network.startBallot(verifier)
    await network.waitForRequests(1)
    let waiting = await voting.isBlockedAfter(50.milliseconds)
    check:
      waiting
      network.client.asked.len == 1
    network.reply(newSeqWith(4, Reachable))

    let verdict = await voting
    check:
      verdict == AddrState.Confirmed
      network.client.asked.len == 1

  asyncTest "the first failure opens the requests for the rest of the quorum":
    let
      network = await startVoters(5)
      verifier = network.makeVerifier(negativeQuorum = 3, positiveQuorum = 1)
      connManager = network.switch.connManager
    var slots: seq[ConnectionSlot]
    defer:
      for slot in slots:
        slot.release()
      await network.stop()

    # two votes are left after the failure, and one free slot is a margin
    for (freeSlots, openRequests) in [(5, 2), (3, 2), (2, 1)]:
      checkpoint("free slots: " & $freeSlots)
      while connManager.availableSlots(In) > freeSlots:
        slots.add(connManager.tryGetIncomingSlot().get())
      let voting = network.startBallot(verifier)
      await network.waitForRequests(1)
      check network.client.open.len == 1

      network.reply(network.client.asked[0], NotReachable)
      await network.waitForRequests(1 + openRequests)
      let waiting = await voting.isBlockedAfter(50.milliseconds)
      check:
        waiting
        network.client.open.len == openRequests
        network.client.asked.len == 1 + openRequests
      network.reply(newSeqWith(5, NotReachable))

      let verdict = await voting
      check:
        verdict == AddrState.Unreachable
        network.client.asked.len == 3
        network.client.mostOpen == openRequests

  asyncTest "two refused dial-backs do not end a ballot which has more voters":
    let
      network = await startVoters(5)
      refusing = network.voters[0 .. 1].mapIt(it.peerId)
    defer:
      await network.stop()
    network.client.refusing = refusing

    # the order of the requests is random
    for _ in 0 ..< 10:
      for (negativeQuorum, positiveQuorum, reply, state) in [
        (3, 1, NotReachable, AddrState.Unreachable),
        (3, 1, Reachable, AddrState.Confirmed),
        (3, 3, Reachable, AddrState.Confirmed),
      ]:
        let
          verifier = network.makeVerifier(negativeQuorum, positiveQuorum)
          verdict = await network.startBallot(verifier, newSeqWith(5, reply))
        check:
          verdict == state
          network.client.asked.deduplicate() == network.client.asked

  asyncTest "a ballot without a conclusive reply ends at the limit of its requests":
    let
      network = await startVoters(6)
      verifier = network.makeVerifier(quorum = 1)
    defer:
      await network.stop()
    network.client.refusing = network.voters.mapIt(it.peerId)

    let verdict = await network.startBallot(verifier)
    check:
      verdict.isNone()
      # twice the quorum and two more
      network.client.asked.len == 4

  asyncTest "the free incoming slots limit the open requests":
    let
      network = await startVoters(5)
      verifier = network.makeVerifier(quorum = 3)
      connManager = network.switch.connManager
    var slots: seq[ConnectionSlot]
    defer:
      for slot in slots:
        slot.release()
      await network.stop()

    for freeSlots in [5, 4, 3, 2]:
      let openRequests = min(freeSlots - 1, 3)
      while connManager.availableSlots(In) > freeSlots:
        slots.add(connManager.tryGetIncomingSlot().get())
      let voting = network.startBallot(verifier)
      await network.waitForRequests(openRequests)
      network.reply(newSeqWith(5, Reachable))

      let verdict = await voting
      check:
        verdict == AddrState.Confirmed
        network.client.mostOpen == openRequests

    # the last slot is a margin for a peer which connects to us
    slots.add(connManager.tryGetIncomingSlot().get())
    let verdict = await network.startBallot(verifier, newSeqWith(5, Reachable))
    check:
      verdict.isNone()
      network.client.asked.len == 0

  asyncTest "a quorum decides and an inconclusive reply does not":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(quorum = 2)
    defer:
      await network.stop()

    for (replies, expected) in [
      ([Reachable, Unknown, Reachable], Opt.some(AddrState.Confirmed)),
      ([Reachable, NotReachable, Reachable], Opt.some(AddrState.Confirmed)),
      ([Unknown, NotReachable, NotReachable], Opt.some(AddrState.Unreachable)),
      ([Reachable, NotReachable, NotReachable], Opt.some(AddrState.Unreachable)),
      ([Reachable, NotReachable, Unknown], Opt.none(AddrState)),
      ([Reachable, Unknown, Unknown], Opt.none(AddrState)),
      ([Unknown, Unknown, Unknown], Opt.none(AddrState)),
    ]:
      checkpoint($replies)
      let verdict = await network.startBallot(verifier, replies)
      check:
        verdict == expected
        # the first two replies can decide the ballot, or make a quorum impossible
        network.client.asked.len in 2 .. 3

  asyncTest "a late reply completes the quorum":
    let
      network = await startVoters(2)
      verifier = network.makeVerifier(quorum = 2)
    defer:
      await network.stop()

    let
      voting = network.startBallot(verifier, [Reachable])
      waiting = await voting.isBlockedAfter(50.milliseconds)
    network.reply(network.voters[1].peerId, Reachable)

    let verdict = await voting
    check:
      waiting
      verdict == AddrState.Confirmed

  asyncTest "a positive quorum does not wait for a silent voter":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(negativeQuorum = 3, positiveQuorum = 1)
      started = Moment.now()
    defer:
      await network.stop()

    let voting = network.startBallot(verifier)
    await network.waitForRequests(1)
    network.reply(network.client.asked[0], NotReachable)
    await network.waitForRequests(3)
    network.reply(network.client.asked[1], Reachable)

    let verdict = await voting
    check:
      verdict == AddrState.Confirmed
      network.client.open.len == 0
      Moment.now() - started < DefaultDialTimeout

  asyncTest "a negative quorum does not wait for a silent voter":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(negativeQuorum = 2, positiveQuorum = 3)
      started = Moment.now()
    defer:
      await network.stop()

    let verdict = await network.startBallot(verifier, [NotReachable, NotReachable])
    check:
      verdict == AddrState.Unreachable
      network.client.asked.len == 3
      network.client.open.len == 0
      Moment.now() - started < DefaultDialTimeout

  asyncTest "a ballot which lost its quorum does not wait for a silent voter":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(quorum = 3)
      started = Moment.now()
    defer:
      await network.stop()

    let verdict = await network.startBallot(verifier, [Unknown])
    check:
      verdict.isNone()
      network.client.asked.len == 3
      network.client.open.len == 0
      Moment.now() - started < DefaultDialTimeout

  asyncTest "requests which fail end the ballot without a verdict":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(quorum = 2)
      started = Moment.now()
    defer:
      await network.stop()

    network.client.failing = network.voters.mapIt(it.peerId)
    let verdict = await network.startBallot(verifier)
    check:
      verdict.isNone()
      # one voter is left, and it cannot make a quorum of two
      network.client.asked.len == 2
      Moment.now() - started < DefaultDialTimeout

  asyncTest "a cancelled verification ends its open requests":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(quorum = 2)
    defer:
      await network.stop()

    let voting = network.startBallot(verifier)
    await network.waitForRequests(2)
    await voting.cancelAndWait()
    check:
      voting.cancelled()
      network.client.open.len == 0

  asyncTest "a cancelled verification waits for the end of its open requests":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(quorum = 3)
    defer:
      await network.stop()

    network.client.cancelGate = newAsyncEvent()
    let voting = network.startBallot(verifier)
    await network.waitForRequests(3)
    voting.cancelSoon()
    let waiting = await voting.isBlockedAfter(50.milliseconds)
    check:
      waiting
      network.client.open.len == 3

    network.client.cancelGate.fire()
    await voting.join()
    check:
      voting.cancelled()
      network.client.open.len == 0

  asyncTest "a verdict waits for the end of the requests which it cancels":
    let
      network = await startVoters(3)
      verifier = network.makeVerifier(negativeQuorum = 2, positiveQuorum = 3)
    defer:
      await network.stop()

    network.client.cancelGate = newAsyncEvent()
    let
      voting = network.startBallot(verifier, [NotReachable, NotReachable])
      waiting = await voting.isBlockedAfter(50.milliseconds)
    check:
      waiting
      network.client.open == @[network.voters[2].peerId]

    network.client.cancelGate.fire()
    let verdict = await voting
    check:
      verdict == AddrState.Unreachable
      network.client.open.len == 0

  asyncTest "a dial-back connection which stays open does not block the verifier":
    let
      network = await startVoters(1)
      verifier = network.makeVerifier(quorum = 1)
      voter = network.voters[0]
    defer:
      await network.stop()

    let dialedBack = newFuture[void]("dialedBack")
    proc onConnected(
        peerId: PeerId, event: ConnEvent
    ) {.async: (raises: [CancelledError]).} =
      if peerId == voter.peerId and event.incoming and not dialedBack.finished():
        dialedBack.complete()

    network.switch.connManager.addConnEventHandler(onConnected, ConnEventKind.Connected)
    let voting = network.startBallot(verifier)
    await network.waitForRequests(1)
    let dialBack = await voter.dialer.dialAndUpgrade(
      Opt.some(network.switch.peerId), network.switch.peerAddrs
    )
    await dialedBack
    check voter.peerId in network.switch.connectedPeers(Direction.In)
    network.reply(voter.peerId, Reachable)

    let verdict = await voting
    check:
      verdict == AddrState.Confirmed
      voter.peerId in network.switch.connectedPeers(Direction.In)
    await dialBack.close()

suite "AutonatV2 verifier with servers":
  teardown:
    checkTrackers()

  proc makeServers(count: int): seq[Switch] =
    newSeqWith(
      count,
      makeStandardSwitchBuilder(TcpAutoAddress)
        .withAutonatV2Server(AutonatV2Config.new(allowPrivateAddresses = true))
        .build(),
    )

  asyncTest "the same servers check one address after the other":
    let
      client = AutonatV2Client.new(rng())
      switch = makeStandardSwitch(TcpAutoAddress)
      servers = makeServers(2)
      verifier =
        AutonatV2Verifier.new(switch, client, negativeQuorum = 2, positiveQuorum = 2)
      closedPort = ma("/ip4/127.0.0.1/tcp/1")
    switch.mount(client)
    startAndDeferStop(servers & switch)
    for server in servers:
      await switch.connect(server)

    # each server must close its dial-back connection before it can vote again
    for _ in 0 ..< 5:
      for listenAddr in switch.peerAddrs:
        let verdict = await verifier.verify(listenAddr)
        check verdict == AddrState.Confirmed
      let verdict = await verifier.verify(closedPort)
      check verdict == AddrState.Unreachable

  asyncTest "a node with one slot for the dial backs asks one server at a time":
    let
      client = AutonatV2Client.new(rng())
      switch = makeStandardSwitchBuilder(TcpAutoAddress).withMaxInOut(2, 10).build()
      servers = makeServers(3)
      verifier =
        AutonatV2Verifier.new(switch, client, negativeQuorum = 3, positiveQuorum = 3)
    switch.mount(client)
    startAndDeferStop(servers & switch)
    for server in servers:
      await switch.connect(server)

    for listenAddr in switch.peerAddrs:
      let verdict = await verifier.verify(listenAddr)
      check verdict == AddrState.Confirmed
