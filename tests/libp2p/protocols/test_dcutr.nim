# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/sequtils
import chronos, results
import stew/byteutils
import ../../../libp2p/protocols/connectivity/dcutr/core as dcore
import ../../../libp2p/protocols/connectivity/dcutr/[client, server]
from ../../../libp2p/protocols/connectivity/autonat/types import NetworkReachability
from ../../../libp2p/protocols/identify import IdentifyCodec
import ../../../libp2p/connmanager
import ../../../libp2p/protocols/connectivity/relay/[relay, client as relayclient]
import ../../../libp2p/protocols/connectivity/relay/rconn
import ../../../libp2p/[builders, dialer, peerstore, utils/future, wire]
import ../../../libp2p/stream/[bridgestream, bufferstream]
import ../../stubs/[dcutrstub, switchstub]
import
  ../../tools/[
    bufferstream, crypto, futures, multiaddress, stall_server, switch_builder, unittest
  ]

proc makeSwitch(
    address: MultiAddress = TcpAutoAddress, relayClient: RelayClient = nil
): Switch =
  makeStandardSwitchBuilder(address)
    .withCircuitRelay(
      if relayClient.isNil:
        RelayClient.new()
      else:
        relayClient
    )
    .build()

proc connectOverRelay(
    behindNAT, public: Switch,
    relayClient: RelayClient,
    address: MultiAddress = TcpAutoAddress,
): Future[Switch] {.async.} =
  ## Connects `public` to `behindNAT` through a new relay, the setting DCUtR upgrades.
  let relay = makeStandardSwitchBuilder(address).withCircuitRelay(Relay.new()).build()
  await relay.start()
  await behindNAT.connect(relay.peerId, relay.peerAddrs)
  discard await relayClient.reserve(relay.peerId, relay.peerAddrs)
  let circuit = MultiAddress
    .init($relay.peerAddrs[0] & "/p2p/" & $relay.peerId & "/p2p-circuit")
    .get()
  await public.connect(behindNAT.peerId, @[circuit])
  relay

proc waitDirectConnIdentified(
    clientSwitch: Switch, serverPeerId: PeerId
): Future[void].Raising([CancelledError]) =
  # Completes once the direct (second) connection to `serverPeerId` has been
  # fully identified. The inbound upgrade bumps connCount before opening the
  # identify stream, so waiting on connCount alone tears the switch down while
  # that identify LPChannel is still being opened, leaking it on slow runners.
  let identified =
    Future[void].Raising([CancelledError]).init("dcutr direct connection identified")

  proc onIdentified(
      peerId: PeerId, event: PeerEvent
  ): Future[void] {.async: (raises: [CancelledError]).} =
    if peerId == serverPeerId and clientSwitch.connManager.connCount(serverPeerId) == 2:
      identified.completeOnce()

  clientSwitch.connManager.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  identified

proc addDirectConn(behindNAT, public: Switch) {.async.} =
  ## Connects `public` directly to `behindNAT` and keeps the relayed connection open.
  let directConnIdentified = waitDirectConnIdentified(behindNAT, public.peerId)
  await public.connect(behindNAT.peerId, behindNAT.peerAddrs, reuseConnection = false)
  await directConnIdentified

type StreamDialer = ref object of Dialer
  ## Gives `stream` to each dial. With no stream, a dial ends only when it is cancelled.
  stream: Stream

method dial(
    self: StreamDialer, peerId: PeerId, protos: seq[ProtoCodec]
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError]).} =
  if self.stream.isNil():
    await waitForCancellation()
  self.stream

proc stalledStream(stalledWrite: int): TestBufferStream =
  ## A stream where the write with the number `stalledWrite` does not end.
  var writes = 0
  TestBufferStream.new(
    proc(data: sink seq[byte]) {.async: (raises: [CancelledError, LPStreamError]).} =
      writes.inc()
      if writes == stalledWrite:
        await waitForCancellation()
  )

proc pushMsg(
    stream: TestBufferStream, msgType: MsgType, addrs: seq[MultiAddress]
) {.async.} =
  let pb = DcutrMsg(msgType: msgType, addrs: addrs).encode()
  await stream.pushData(@[pb.len.byte] & pb)

proc noConnection(): Future[void].Raising([DialFailedError, CancelledError]) =
  ## The peer opens no connection.
  Future[void].Raising([DialFailedError, CancelledError]).init("no incoming connection")

proc quicAddrs(count: int): seq[MultiAddress] =
  toSeq(1 .. count).mapIt(ma("/ip4/127.0.0." & $it & "/udp/4001/quic-v1"))

proc tcpAddrs(count: int): seq[MultiAddress] =
  toSeq(1 .. count).mapIt(ma("/ip4/127.0.0." & $it & "/tcp/4001"))

type PunchAddrs = object ## The addresses that a peer uses in one hole punch.
  sent: seq[MultiAddress]
  dialed: seq[seq[MultiAddress]]

proc initiatorAddrs(
    switch: SwitchStub, client: DcutrClient, ownAddrs, peerAddrs: seq[MultiAddress]
): Future[PunchAddrs] {.async.} =
  ## Runs a hole punch of `client` with a peer that answers with `peerAddrs`.
  let
    (stream, peerStream) = bridgedConnections()
    dials = switch.stubDials()
  switch.dialer = StreamDialer(stream: stream)
  let punch = client.tryStartSync(switch, PeerId.random(), ownAddrs)
  let connectMsg = await peerStream.receive(MsgType.Connect)
  await peerStream.send(MsgType.Connect, peerAddrs)
  discard await punch
  PunchAddrs(sent: connectMsg.addrs, dialed: dials.dialed)

proc receiverAddrs(
    switch: SwitchStub, server: Dcutr, ownAddrs, peerAddrs: seq[MultiAddress]
): Future[PunchAddrs] {.async.} =
  ## Runs a hole punch of a peer that sends `peerAddrs` to `server`.
  let
    (stream, peerStream) = bridgedConnections()
    dials = switch.stubDials()
  switch.addressManager.setAnnouncedAddrs(ownAddrs)
  await switch.refreshAddresses()
  let served = server.handler(RelayConnection.new(stream, 0, 0), DcutrCodec)
  await peerStream.send(MsgType.Connect, peerAddrs)
  let answer = await peerStream.receive(MsgType.Connect)
  await peerStream.send(MsgType.Sync, @[])
  await served
  PunchAddrs(sent: answer.addrs, dialed: dials.dialed)

proc checkNoExpectedConnection(switch: Switch, peerId: PeerId) {.async.} =
  for dir in Direction:
    let expected = switch.connManager.expectConnection(peerId, dir)
    check not expected.finished()
    await expected.cancelAndWait()

suite "Dcutr":
  teardown:
    checkTrackers()

  asyncTest "Connect msg Encode / Decode":
    const pbHexReference = "08641208040000000006000012080400000000060000"

    let addrs = @[TcpWildcardAddress, TcpWildcardAddress]
    let connectMsg = DcutrMsg(msgType: MsgType.Connect, addrs: addrs)

    let pb = connectMsg.encode()
    let connectMsgDecoded = DcutrMsg.decode(pb).valueOr:
      raise newException(DcutrError, "Failed to decode a Connect message.")

    check connectMsg == connectMsgDecoded
    check pb == hexToSeqByte(pbHexReference)

  asyncTest "Sync msg Encode / Decode":
    const pbHexReference = "08ac021208040000000006000012080400000000060000"

    let addrs = @[TcpWildcardAddress, TcpWildcardAddress]
    let syncMsg = DcutrMsg(msgType: MsgType.Sync, addrs: addrs)

    let pb = syncMsg.encode()
    let syncMsgDecoded = DcutrMsg.decode(pb).valueOr:
      raise newException(DcutrError, "Failed to decode a Sync message.")

    check syncMsg == syncMsgDecoded
    check pb == hexToSeqByte(pbHexReference)

  asyncTest "DCUtR initiator skips DNS-only addresses":
    let switch = makeSwitch()
    let synced = await DcutrClient.new().tryStartSync(
      switch, switch.peerId, @[ma("/dns4/example.com/tcp/3456")]
    )
    check synced.isOk()

  test "punch targets keep public addresses unless private ones are allowed":
    let addrs = @[
      ma("/ip4/8.8.8.8/tcp/4001"),
      ma("/ip4/127.0.0.1/tcp/4001"),
      ma("/ip4/192.168.1.5/udp/4001/quic-v1"),
      ma("/ip6/::1/tcp/4001"),
      ma("/dns4/example.com/tcp/4001"),
    ]
    check:
      punchTargets(addrs, allowPrivateAddrs = false) == @[ma("/ip4/8.8.8.8/tcp/4001")]
      punchTargets(addrs, allowPrivateAddrs = true) == addrs[0 .. 3]

  asyncTest "DCUtR initiator skips private addresses":
    let switch = makeSwitch()
    let synced = await DcutrClient.new().tryStartSync(
      switch, switch.peerId, @[ma("/ip4/127.0.0.1/tcp/3456")]
    )
    check synced.isOk()

  asyncTest "DCUtR receiver does not dial loopback addresses by default":
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(relayClient = relayClient)
    let publicSwitch = SwitchStub.new(makeSwitch())
    publicSwitch.mount(Dcutr.new(publicSwitch))

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()

    var connectCalls = 0
    publicSwitch.connectStub = proc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      inc connectCalls

    # the initiator offers its loopback listen addresses
    let synced = await DcutrClient
      .new(connectTimeout = 300.millis, allowPrivateAddrs = true)
      .tryStartSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
    check:
      synced.isErr()
      not synced.isParentErrOf(AsyncTimeoutError) # refused, not attempted
      connectCalls == 0

  asyncTest "DCUtR establishes a new connection":
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(relayClient = relayClient)
    let publicSwitch = makeSwitch()

    let dcutrProto = Dcutr.new(publicSwitch, allowPrivateAddrs = true)
    publicSwitch.mount(dcutrProto)

    let directConnIdentified =
      waitDirectConnIdentified(behindNATSwitch, publicSwitch.peerId)

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()

    for t in behindNATSwitch.transports:
      t.networkReachability = NetworkReachability.NotReachable

    # The receiver dials back on loopback and that inbound connection completes the sync.
    let synced = await DcutrClient.new(allowPrivateAddrs = true).tryStartSync(
      behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs
    )
    check synced.isOk()

    # wait until it is identified so teardown doesn't race the inbound identify stream
    await directConnIdentified

  asyncTest "DCUtR receiver ignores a Connect over a direct connection":
    let behindNATSwitch = makeSwitch()
    let publicSwitch = makeSwitch()
    publicSwitch.mount(Dcutr.new(publicSwitch, allowPrivateAddrs = true))

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    await publicSwitch.connect(behindNATSwitch)

    let synced = await DcutrClient
      .new(connectTimeout = 300.millis, allowPrivateAddrs = true)
      .tryStartSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
    check:
      synced.isErr()
      not synced.isParentErrOf(AsyncTimeoutError) # refused, not attempted
      publicSwitch.connManager.connCount(behindNATSwitch.peerId) == 1

  asyncTest "DCUtR receiver ignores a Connect once a direct connection exists":
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(relayClient = relayClient)
    let publicSwitch = makeSwitch()
    publicSwitch.mount(Dcutr.new(publicSwitch, allowPrivateAddrs = true))

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()
    await publicSwitch.connect(
      behindNATSwitch.peerId,
      behindNATSwitch.peerAddrs,
      forceDial = true,
      reuseConnection = false,
    )
    check publicSwitch.connManager.connCount(behindNATSwitch.peerId) == 2

    let synced = await DcutrClient
      .new(connectTimeout = 300.millis, allowPrivateAddrs = true)
      .tryStartSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
    check:
      synced.isErr()
      publicSwitch.connManager.connCount(behindNATSwitch.peerId) == 2

  asyncTest "DCUtR receiver ignores a relayed Connect once a direct connection exists":
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(relayClient = relayClient)
    let publicSwitch = makeSwitch()
    publicSwitch.mount(Dcutr.new(publicSwitch, allowPrivateAddrs = true))

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()
    await addDirectConn(behindNATSwitch, publicSwitch)

    # A dial uses the direct connection, so open the stream on the relayed one.
    let relayed =
      behindNATSwitch.connManager.getConnections(publicSwitch.peerId).tryGet()[0]
    let stream = await behindNATSwitch.dialer.negotiateStream(
      await behindNATSwitch.connManager.getStream(relayed), @[DcutrCodec]
    )
    defer:
      await stream.close()
    check stream.isRelayed()

    # The receiver closes the stream and sends no Connect back.
    expect LPStreamError:
      await stream.send(MsgType.Connect, behindNATSwitch.peerAddrs)
      discard await stream.readLp(1024)

  asyncTest "New streams use the direct connection while the relayed one is open":
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(relayClient = relayClient)
    let publicSwitch = makeSwitch()

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()
    await addDirectConn(behindNATSwitch, publicSwitch)

    for (switch, remote) in [
      (behindNATSwitch, publicSwitch), (publicSwitch, behindNATSwitch)
    ]:
      let
        conns = switch.connManager.getConnections(remote.peerId).tryGet()
        direct = conns[^1].connection.getUnderlying() # the newer connection
        stream = await switch.dial(remote.peerId, IdentifyCodec)
        streamWithAddrs =
          await switch.dial(remote.peerId, remote.peerAddrs, IdentifyCodec)
      check:
        conns.len == 2
        stream.getUnderlying() == direct
        streamWithAddrs.getUnderlying() == direct
      await allFutures(stream.reset(), streamWithAddrs.reset())

  asyncTest "DCUtR QUIC initiator uses listener role":
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(QuicAutoAddress, relayClient)
    let publicSwitch = makeSwitch(QuicAutoAddress)

    let dcutrProto = Dcutr.new(publicSwitch, allowPrivateAddrs = true)
    publicSwitch.mount(dcutrProto)

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(
      behindNATSwitch, publicSwitch, relayClient, QuicAutoAddress
    )
    defer:
      await relaySwitch.stop()
    let initialConnCount = behindNATSwitch.connManager.connCount(publicSwitch.peerId)
    check initialConnCount == 1

    for t in behindNATSwitch.transports:
      t.networkReachability = NetworkReachability.NotReachable

    let directConnIdentified =
      waitDirectConnIdentified(behindNATSwitch, publicSwitch.peerId)

    # Listener-role dials fail on one machine; the receiver's dial-back completes the sync.
    let synced = await DcutrClient
      .new(connectTimeout = 300.millis, allowPrivateAddrs = true)
      .tryStartSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
    check synced.isOk()

    await directConnIdentified

  template ductrClientTest(
      behindNATSwitch: Switch,
      publicSwitch: SwitchStub,
      relayClient: RelayClient,
      body: untyped,
  ) =
    let dcutrProto = Dcutr.new(publicSwitch, allowPrivateAddrs = true)
    publicSwitch.mount(dcutrProto)

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()

    # A receiver dial-back would complete the expected connection and hide the client failure.
    publicSwitch.connectStub = proc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      raise newException(DialFailedError, "receiver dial-back disabled")

    for t in behindNATSwitch.transports:
      t.networkReachability = NetworkReachability.NotReachable

    body

  asyncTest "Client connect timeout":
    proc connectTimeoutProc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      check not forceDial and bypassBackoff
      await sleepAsync(50.millis)

    let relayClient = RelayClient.new()
    let behindNATSwitch = SwitchStub.new(makeSwitch(relayClient = relayClient))
    let publicSwitch = SwitchStub.new(makeSwitch())
    ductrClientTest(behindNATSwitch, publicSwitch, relayClient):
      # stubbed only now, so the relayed connection is a real one
      behindNATSwitch.connectStub = connectTimeoutProc
      let synced = await DcutrClient
        .new(connectTimeout = 5.millis, allowPrivateAddrs = true)
        .tryStartSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
      check synced.isParentErrOf(AsyncTimeoutError)

  asyncTest "All client connect attempts fail":
    proc connectErrorProc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      raise newException(DialFailedError, "error")

    let relayClient = RelayClient.new()
    let behindNATSwitch = SwitchStub.new(makeSwitch(relayClient = relayClient))
    let publicSwitch = SwitchStub.new(makeSwitch())
    ductrClientTest(behindNATSwitch, publicSwitch, relayClient):
      # stubbed only now, so the relayed connection is a real one
      behindNATSwitch.connectStub = connectErrorProc
      let synced = await DcutrClient
        .new(connectTimeout = 5.millis, allowPrivateAddrs = true)
        .tryStartSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
      check synced.isParentErrOf(AllFuturesFailedError)

  proc ductrServerTest(connectStub: connectStubType) {.async.} =
    let relayClient = RelayClient.new()
    let behindNATSwitch = makeSwitch(relayClient = relayClient)
    let publicSwitch = SwitchStub.new(makeSwitch())

    let dcutrProto =
      Dcutr.new(publicSwitch, connectTimeout = 5.millis, allowPrivateAddrs = true)
    publicSwitch.mount(dcutrProto)

    await allFutures(behindNATSwitch.start(), publicSwitch.start())
    defer:
      await allFutures(behindNATSwitch.stop(), publicSwitch.stop())

    let relaySwitch = await connectOverRelay(behindNATSwitch, publicSwitch, relayClient)
    defer:
      await relaySwitch.stop()

    var connectCalls = 0
    publicSwitch.connectStub = proc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      inc connectCalls
      await connectStub(
        self, peerId, addrs, forceDial, reuseConnection, dir, bypassBackoff
      )

    for t in behindNATSwitch.transports:
      t.networkReachability = NetworkReachability.NotReachable

    # Both peers share one machine, so no TCP simultaneous open occurs and the hole punch hangs.
    check await DcutrClient
      .new(allowPrivateAddrs = true)
      .startSync(behindNATSwitch, publicSwitch.peerId, behindNATSwitch.peerAddrs)
      .isBlockedAfter(300.millis, cancel = true)

    checkUntilTimeout:
      connectCalls > 0

  asyncTest "DCUtR server timeout when establishing a new connection":
    proc connectProc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      check not forceDial and bypassBackoff
      await sleepAsync(50.millis)

    await ductrServerTest(connectProc)

  asyncTest "DCUtR server error when establishing a new connection":
    proc connectProc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      check not forceDial and bypassBackoff
      raise newException(DialFailedError, "error")

    await ductrServerTest(connectProc)

  test "should return valid TCP and QUIC-v1 addresses only":
    let testAddrs = @[
      ma("/ip4/192.0.2.1/tcp/1234"),
      MultiAddress
        .init(
          "/ip4/203.0.113.5/tcp/5678/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
        )
        .tryGet(),
      ma("/ip6/::1/tcp/9012"),
      MultiAddress
        .init(
          "/dns4/example.com/tcp/3456/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
        )
        .tryGet(),
      ma("/ip4/192.0.2.2/udp/3456/quic-v1"),
      MultiAddress
        .init(
          "/ip4/203.0.113.6/udp/4567/quic-v1/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
        )
        .tryGet(),
      MultiAddress
        .init(
          "/dns4/example.org/udp/5678/quic-v1/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
        )
        .tryGet(),
      ma("/ip4/198.51.100.42/udp/7890"),
      ma("/ip4/198.51.100.43/udp/7890/quic"),
    ]

    let expected = @[
      ma("/ip4/192.0.2.1/tcp/1234"),
      ma("/ip4/203.0.113.5/tcp/5678"),
      ma("/ip6/::1/tcp/9012"),
      ma("/dns4/example.com/tcp/3456"),
      ma("/ip4/192.0.2.2/udp/3456/quic-v1"),
      ma("/ip4/203.0.113.6/udp/4567/quic-v1"),
      ma("/dns4/example.org/udp/5678/quic-v1"),
    ]

    let res = getHolePunchableAddrs(testAddrs)

    check res == expected

  asyncTest "DCUtR refuses a message of an unexpected type":
    let (stream, peerStream) = bridgedConnections()
    defer:
      await allFutures(stream.close(), peerStream.close())

    await peerStream.send(MsgType.Sync, @[])
    expect DcutrError:
      discard await stream.receive(MsgType.Connect)

  test "dial targets have a transport and share the limit between QUIC and TCP":
    let
      both = makeStandardSwitch(@[TcpAutoAddress, QuicAutoAddress]).transports
      tcpOnly = makeStandardSwitch(TcpAutoAddress).transports
      quic = quicAddrs(5)
      tcp = tcpAddrs(5)

    check:
      dialTargets(quic[0 .. 3], both, limit = 4) == quic[0 .. 3]
      dialTargets(quic, both, limit = 4) == quic[0 .. 3]
      dialTargets(tcp, both, limit = 4) == tcp[0 .. 3]
      dialTargets(tcp & quic, both, limit = 4) == quic[0 .. 1] & tcp[0 .. 1]
      dialTargets(quic & tcp[0 .. 0], both, limit = 4) == quic[0 .. 2] & tcp[0 .. 0]
      dialTargets(quic[0 .. 0] & tcp, both, limit = 4) == quic[0 .. 0] & tcp[0 .. 2]
      dialTargets(quic & tcp[0 .. 0], tcpOnly, limit = 4) == tcp[0 .. 0]
      dialTargets(quic, tcpOnly, limit = 4).len == 0

  asyncTest "own punch targets come from the first source with a supported address":
    let
      announced = ma("/ip4/8.8.8.1/tcp/4001")
      observed = ma("/ip4/8.8.8.2/tcp/4001")
      confirmed = ma("/ip4/8.8.8.3/tcp/4001")
      switch = makeSwitch()
      manager = switch.addressManager
    await switch.start()
    defer:
      await switch.stop()

    manager.setAnnouncedAddrs(@[announced])
    await switch.refreshAddresses()
    check switch.ownPunchTargets(false, nil) == @[announced]

    var observers: ObserverAddress
    for _ in 1 .. DefaultObservedAddrMinCount:
      check manager.addObservation(PeerId.random(), observed, observers.observerAddr())
    check switch.ownPunchTargets(false, nil) == @[observed]

    manager.add(confirmed, AddrSource.ExplicitIp)
    manager.update(confirmed, AddrState.Confirmed)
    let onlyAnnounced = proc(ma: MultiAddress): bool {.gcsafe, raises: [].} =
      ma == announced
    check:
      switch.ownPunchTargets(false, nil) == @[confirmed]
      switch.ownPunchTargets(false, onlyAnnounced) == @[announced]

  asyncTest "own punch targets have a guessed address only without an announced one":
    let
      switch = makeSwitch()
      manager = switch.addressManager
    await switch.start()
    defer:
      await switch.stop()

    # This NAT gives a different port to each connection, so no port is proven.
    var observers: ObserverAddress
    for port in 40001 .. 40000 + DefaultObservedAddrMinCount:
      check manager.addObservation(
        PeerId.random(), ma("/ip4/8.8.8.8/tcp/" & $port), observers.observerAddr()
      )
    let guesses = manager.boundAddrs.mapIt(manager.externalAddrFor(it))
    check:
      manager.confirmedAddrs().len == 0
      manager.mostObservedProtosAndPorts().len == 0
      punchTargets(guesses, allowPrivateAddrs = false) == guesses
      switch.peerInfo.addrs == manager.boundAddrs
      switch.ownPunchTargets(allowPrivateAddrs = false, nil).len == 0

    let refuseAll = proc(ma: MultiAddress): bool {.gcsafe, raises: [].} =
      false
    manager.setAddressPolicy(refuseAll)
    await switch.refreshAddresses()
    check:
      switch.peerInfo.addrs.len == 0
      switch.ownPunchTargets(allowPrivateAddrs = false, nil) == guesses

  asyncTest "DCUtR initiator times out when the receiver is silent",
    timeout = BelowDefaultTimeouts:
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()
    await net.public.mountStarted(ReceiverStub.new())

    let synced = await DcutrClient
      .new(allowPrivateAddrs = true, handshakeTimeout = 200.millis)
      .tryStartSyncWithOutcome(net.private, net.public.peerId, net.private.peerAddrs)
    check synced.isParentErrOf(AsyncTimeoutError)

  asyncTest "hasDirectConnection ignores relayed and closed connections":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    let peerId = net.private.peerId
    await net.connectOverRelay()
    check not net.public.hasDirectConnection(peerId)
    await net.connectDirectly()
    check net.public.hasDirectConnection(peerId)

    let conns = net.public.connManager.getConnections(peerId).get()
    let direct = conns.mapIt(it.connection).filterIt(not it.isRelayed())
    # `ConnManager` drops the connection only after its close.
    let closed = direct[0].close()
    check:
      net.public.connManager.connCount(peerId) == 2
      not net.public.hasDirectConnection(peerId)
    await closed

  asyncTest "DCUtR receiver resets the stream of a peer with a direct connection",
    timeout = BelowDefaultTimeouts:
    let
      stream = TestBufferStream.new()
      served = await Dcutr.new(makeSwitch()).tryServeSync(stream)
    check:
      served.isNone()
      stream.wasResetLocally()

  asyncTest "DCUtR peers reset the stream of a hole punch that fails":
    let
      net = await RelayNetwork.start()
      client = DcutrClient.new(connectTimeout = 50.millis, allowPrivateAddrs = true)
      server =
        Dcutr.new(net.private, connectTimeout = 50.millis, allowPrivateAddrs = true)
      receiver = ReceiverStub.new(Opt.some(net.public.peerAddrs))
    defer:
      await net.stop()
    await net.connectOverRelay()
    await net.private.mountStarted(server)
    await net.public.mountStarted(receiver)
    net.private.stubDials()

    let synced =
      await client.tryStartSync(net.private, net.public.peerId, net.private.peerAddrs)
    check synced.isErr()
    await receiver.ended.wait()
    check receiver.endError of LPStreamResetError

    let stream = await net.public.startPunch(net.private)
    discard await stream.receive(MsgType.Connect)
    await stream.send(MsgType.Sync, @[])
    expect LPStreamResetError:
      discard await stream.readLp(1024)
    await stream.close()

  asyncTest "DCUtR initiator limits the time of a stream open and of each write",
    timeout = BelowDefaultTimeouts:
    for stalledWrite in 0 .. 2:
      checkpoint "stalled write: " & $stalledWrite
      let
        switch = makeSwitch()
        stream = stalledStream(stalledWrite)
      stream.peerId = PeerId.random()
      switch.dialer = StreamDialer(stream: if stalledWrite == 0: nil else: stream)
      await stream.pushMsg(MsgType.Connect, tcpAddrs(1))

      let synced = await DcutrClient
        .new(allowPrivateAddrs = true, handshakeTimeout = 20.millis)
        .tryStartSync(switch, stream.peerId, tcpAddrs(1))
      check synced.isParentErrOf(AsyncTimeoutError)
      await switch.checkNoExpectedConnection(stream.peerId)
      await stream.close()

  asyncTest "DCUtR receiver limits the time of each message and of each write",
    timeout = BelowDefaultTimeouts:
    let switch = makeSwitch()
    await switch.start()
    defer:
      await switch.stop()
    let
      server = Dcutr.new(switch, allowPrivateAddrs = true, handshakeTimeout = 20.millis)
      noTarget = @[ma("/dns4/example.com/tcp/4001")]

    # The initiator sends at most the Connect message, and never the Sync message.
    for (sendsConnect, stallsAnswer, peerAddrs) in [
      (false, false, tcpAddrs(1)),
      (true, false, tcpAddrs(1)),
      (true, false, noTarget),
      (true, true, tcpAddrs(1)),
      (true, true, noTarget),
    ]:
      checkpoint "sends the Connect message: " & $sendsConnect & ", stalls the answer: " &
        $stallsAnswer & ", addresses: " & $peerAddrs
      let
        stream = stalledStream(stalledWrite = if stallsAnswer: 1 else: 0)
        relayed = RelayConnection.new(stream, 0, 0)
      relayed.peerId = PeerId.random()
      if sendsConnect:
        await stream.pushMsg(MsgType.Connect, peerAddrs)

      await server.handler(relayed, DcutrCodec)
      check stream.wasResetLocally()
      await switch.checkNoExpectedConnection(relayed.peerId)

  asyncTest "DCUtR initiator skips a hole punch without a public address of both peers":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()
    let receiver = ReceiverStub.new(Opt.some(net.public.peerAddrs))
    await net.public.mountStarted(receiver)

    let client = DcutrClient.new()
    let withoutOwn = await client.tryStartSyncWithOutcome(
      net.private, net.public.peerId, net.private.peerAddrs
    )
    check:
      withoutOwn.get(DcutrOutcome.Upgraded) == DcutrOutcome.Skipped
      not receiver.connected.isSet()

    let withoutPeer = await client.tryStartSyncWithOutcome(
      net.private, net.public.peerId, @[ma("/ip4/8.8.8.8/tcp/4001")]
    )
    check:
      withoutPeer.get(DcutrOutcome.Upgraded) == DcutrOutcome.Skipped
      receiver.connected.isSet()

  asyncTest "DCUtR receiver reports the outcome of each hole punch",
    timeout = BelowDefaultTimeouts:
    type PeerStep = enum
      SendSync
      SendConnect
      SendGarbage
      EndStream
      StaySilent

    const
      Skipped = Opt.some(DcutrOutcome.Skipped)
      Failed = Opt.none(DcutrOutcome)
    let
      private = @[ma("/ip4/192.168.1.5/tcp/4001")]
      public = @[ma("/ip4/8.8.8.8/tcp/4001")]
      switch = SwitchStub.new(makeSwitch())
      server =
        Dcutr.new(switch, connectTimeout = 50.millis, handshakeTimeout = 50.millis)
    await switch.start()
    defer:
      await switch.stop()
    switch.stubDials()

    # The peer does its step after it gets the addresses of this node.
    for (ownAddrs, peerAddrs, step, expected, isReset) in [
      (private, public, StaySilent, Skipped, false),
      (public, private, SendSync, Skipped, false),
      (public, private, EndStream, Skipped, true),
      (public, private, StaySilent, Skipped, true),
      (public, public, SendSync, Failed, true),
      (public, public, SendConnect, Failed, true),
      (public, public, SendGarbage, Failed, true),
      (public, public, EndStream, Failed, true),
      (public, public, StaySilent, Failed, true),
    ]:
      checkpoint "own: " & $ownAddrs & ", peer: " & $peerAddrs & ", step: " & $step
      switch.addressManager.setAnnouncedAddrs(ownAddrs)
      await switch.refreshAddresses()
      let
        (stream, peerStream) = bridgedConnections()
        relayed = RelayConnection.new(stream, 0, 0)
        served = server.tryServeSync(relayed)
      await peerStream.send(MsgType.Connect, peerAddrs)
      if ownAddrs == public:
        let answer = await peerStream.receive(MsgType.Connect)
        check answer.addrs == public
        case step
        of SendSync:
          await peerStream.send(MsgType.Sync, @[])
        of SendConnect:
          await peerStream.send(MsgType.Connect, peerAddrs)
        of SendGarbage:
          await peerStream.writeLp(@[0xff'u8])
        of EndStream:
          await peerStream.close()
        of StaySilent:
          discard

      let outcome = await served
      check:
        outcome.get().optValue() == expected
        relayed.wasResetLocally() == isReset
      await relayed.close()

  asyncTest "DCUtR initiator reports an upgrade when a direct connection opens":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()
    await net.public.mountStarted(Dcutr.new(net.public, allowPrivateAddrs = true))

    net.private.stubDials()
    let synced = await DcutrClient.new(allowPrivateAddrs = true).tryStartSyncWithOutcome(
      net.private, net.public.peerId, net.private.peerAddrs
    )
    check:
      synced.get(DcutrOutcome.Skipped) == DcutrOutcome.Upgraded
      net.private.hasDirectConnection(net.public.peerId)
    await net.waitDirectIdentified()

  asyncTest "failed hole punch is an upgrade when a direct connection opens during it":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()

    # The direct connection of the first hole punch is older than the second one.
    for connects in [true, false]:
      checkpoint "a direct connection opens: " & $connects
      let (stream, peerStream) = bridgedConnections()
      stream.peerId = net.public.peerId
      net.private.dialer = StreamDialer(stream: stream)
      let punch = DcutrClient.new(allowPrivateAddrs = true).tryStartSyncWithOutcome(
          net.private, net.public.peerId, net.private.peerAddrs
        )
      discard await peerStream.receive(MsgType.Connect)
      if connects:
        await net.connectDirectly()
      await peerStream.close()

      let synced = await punch
      check:
        synced.isOk() == connects
        synced.get(DcutrOutcome.Upgraded) == DcutrOutcome.Upgraded
    await net.waitDirectIdentified()

  asyncTest "served hole punch is an upgrade when a direct connection opens during it":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()

    let
      server = Dcutr.new(net.public, allowPrivateAddrs = true)
      (stream, peerStream) = bridgedConnections()
      relayed = RelayConnection.new(stream, 0, 0)
    relayed.peerId = net.private.peerId
    let served = server.tryServeSync(relayed)
    await peerStream.send(MsgType.Connect, net.private.peerAddrs)
    discard await peerStream.receive(MsgType.Connect)
    await net.connectDirectly()
    await peerStream.close()

    let upgraded = await served
    check upgraded.get().get(DcutrOutcome.Skipped) == DcutrOutcome.Upgraded
    # The next hole punch comes from a peer that has a direct connection.
    let ignored = await server.tryServeSync(relayed)
    check ignored.isNone()
    await net.waitDirectIdentified()

  asyncTest "DCUtR initiator waits for a direct connection after a relayed one":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()
    let receiver = ReceiverStub.new(Opt.some(net.public.peerAddrs))
    await net.public.mountStarted(receiver)
    net.private.stubDials(coordinated = DialBehavior.Hold)

    let punch = DcutrClient.new(allowPrivateAddrs = true).tryStartSyncWithOutcome(
        net.private, net.public.peerId, net.private.peerAddrs
      )
    await receiver.synced.wait()
    await net.connectOverRelay()
    check:
      net.private.connManager.connCount(net.public.peerId) == 2
      not punch.finished()

    await net.connectDirectly()
    let synced = await punch
    check synced.get(DcutrOutcome.Skipped) == DcutrOutcome.Upgraded
    await net.waitDirectIdentified()

  asyncTest "DCUtR receiver forgets the punched address":
    let net = await RelayNetwork.start()
    defer:
      await net.stop()
    await net.connectOverRelay()

    let
      server = Dcutr.new(net.public, allowPrivateAddrs = true)
      served = newAsyncEvent()
    var upgraded = false
    server.handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      let outcome = await server.tryServeSync(stream)
      upgraded = outcome.get().get(DcutrOutcome.Skipped) == DcutrOutcome.Upgraded
      served.fire()
    await net.public.mountStarted(server)

    net.private.stubDials()
    let synced = await DcutrClient.new(allowPrivateAddrs = true).tryStartSync(
      net.private, net.public.peerId, net.private.peerAddrs
    )
    check synced.isOk()
    await served.wait()

    let
      store = net.public.peerStore
      connectedAddrs = store[AddressBook]
        .entries(net.private.peerId)
        .filterIt(it.confidence == AddressConfidence.High)
        .mapIt(it.address)
    check:
      upgraded
      net.public.hasDirectConnection(net.private.peerId)
      store[LastSeenOutboundBook][net.private.peerId].isNone()
      connectedAddrs.allIt(it.isCircuitRelayMA())
    await net.waitDirectIdentified()

  asyncTest "cancelled DCUtR initiator leaves no dial and no expected connection":
    let
      switch = SwitchStub.new(makeSwitch())
      dials = switch.stubDials(coordinated = DialBehavior.Hold)
      (stream, peerStream) = bridgedConnections()
    stream.peerId = PeerId.random()
    switch.dialer = StreamDialer(stream: stream)

    let punch = DcutrClient.new(allowPrivateAddrs = true).tryStartSync(
        switch, stream.peerId, tcpAddrs(1)
      )
    discard await peerStream.receive(MsgType.Connect)
    await peerStream.send(MsgType.Connect, tcpAddrs(1))
    await dials.holding.wait()
    await punch.cancelAndWait()
    check dials.held == 0
    await switch.checkNoExpectedConnection(stream.peerId)

  asyncTest "cancelled DCUtR receiver leaves no dial and no expected connection":
    let
      switch = SwitchStub.new(makeSwitch())
      dials = switch.stubDials(coordinated = DialBehavior.Hold)
      (stream, peerStream) = bridgedConnections()
      relayed = RelayConnection.new(stream, 0, 0)
    relayed.peerId = PeerId.random()
    await switch.start()
    defer:
      await switch.stop()

    let served =
      Dcutr.new(switch, allowPrivateAddrs = true).handler(relayed, DcutrCodec)
    await peerStream.send(MsgType.Connect, tcpAddrs(1))
    discard await peerStream.receive(MsgType.Connect)
    await peerStream.send(MsgType.Sync, @[])
    await dials.holding.wait()
    await served.cancelAndWait()
    check dials.held == 0
    await switch.checkNoExpectedConnection(relayed.peerId)

  asyncTest "DCUtR peers send and dial only the addresses that their policies accept":
    let
      own = tcpAddrs(2)
      peer = tcpAddrs(5)[2 .. 4]
      switch = SwitchStub.new(makeSwitch())
      addressPolicy = proc(ma: MultiAddress): bool {.gcsafe, raises: [].} =
        ma notin [own[1], peer[1]]
    await switch.start()
    defer:
      await switch.stop()
    # It applies only to the addresses of the peer.
    switch.peerStore.addressPolicy = proc(
        ma: MultiAddress
    ): bool {.gcsafe, raises: [].} =
      ma notin [own[0], peer[2]]

    let
      client = DcutrClient.new(
        connectTimeout = 20.millis,
        allowPrivateAddrs = true,
        addressPolicy = addressPolicy,
      )
      server = Dcutr.new(
        switch,
        connectTimeout = 20.millis,
        allowPrivateAddrs = true,
        addressPolicy = addressPolicy,
      )
      initiator = await switch.initiatorAddrs(client, own, peer)
      receiver = await switch.receiverAddrs(server, own, peer)
      expected = PunchAddrs(sent: own[0 .. 0], dialed: @[peer[0 .. 0]])
    check:
      initiator == expected
      receiver == expected

  asyncTest "DCUtR peers without QUIC dial a TCP address after eight QUIC addresses":
    let
      own = tcpAddrs(1)
      peer = quicAddrs(8) & tcpAddrs(1)
      switch = SwitchStub.new(makeSwitch())
    await switch.start()
    defer:
      await switch.stop()

    let
      client = DcutrClient.new(connectTimeout = 20.millis, allowPrivateAddrs = true)
      server = Dcutr.new(switch, connectTimeout = 20.millis, allowPrivateAddrs = true)
      initiator = await switch.initiatorAddrs(client, own, peer)
      receiver = await switch.receiverAddrs(server, own, peer)
    check:
      initiator.dialed == @[tcpAddrs(1)]
      receiver.dialed == @[tcpAddrs(1)]

  asyncTest "DCUtR dials QUIC addresses before TCP addresses":
    let
      switch = SwitchStub.new(makeSwitch())
      quic = quicAddrs(2)
      tcp = tcpAddrs(2)
    for (addrs, dialed) in [
      (quic, @[quic]), (tcp, @[tcp]), (quic & tcp, @[quic, tcp]), (@[], @[])
    ]:
      checkpoint "addresses: " & $addrs
      let dials = switch.stubDials()
      expect DcutrError:
        await switch.connectDirectly(
          PeerId.random(), addrs, Direction.In, noConnection(), 20.millis
        )
      check dials.dialed == dialed

  asyncTest "DCUtR dials a TCP address while a QUIC address does not answer":
    let switch = makeStandardSwitch(@[TcpAutoAddress, QuicAutoAddress])
    await switch.start()
    let silent = newDatagramTransport(
      proc(
          transp: DatagramTransport, remote: TransportAddress
      ): Future[void] {.async: (raises: []).} =
        discard,
      local = initTAddress("127.0.0.1:0"),
    )
    defer:
      await allFutures(switch.stop(), silent.closeWait())
    let quicAddr = ma("/ip4/127.0.0.1/udp/" & $silent.localAddress().port & "/quic-v1")

    for dir in [Direction.In, Direction.Out]:
      checkpoint "direction: " & $dir
      let stall = startStallServer()
      let accepted = stall.waitAccepted()
      let dial = switch.connectDirectly(
        PeerId.random(), @[quicAddr, stall.address], dir, noConnection(), 400.millis
      )
      discard await race(accepted, dial)
      check accepted.completed()
      await allFutures(dial.cancelAndWait(), accepted.cancelAndWait())
      await stall.stop()
