# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

when not defined(windows):
  import std/os
import chronos
import
  ../../../libp2p/[
    transports/transport,
    transports/tcptransport,
    upgrademngrs/upgrade,
    multiaddress,
    multicodec,
    wire,
    muxers/muxer,
    muxers/mplex/mplex,
    muxers/yamux/yamux,
  ]
import ../../tools/[unittest, multiaddress]
import ./basic_tests
import ./cancellation_tests
import ./connection_tests
import ./stream_tests
import ./tcp_tests

proc tcpTransProvider(): Transport =
  TcpTransport.new(upgrade = Upgrade())

proc mplexStreamProvider(conn: RawConn, handle: bool = true): Muxer =
  let muxer = Mplex.new(conn)
  if handle:
    asyncSpawn muxer.handle()
  muxer

proc yamuxStreamProvider(conn: RawConn, handle: bool = true): Muxer =
  let muxer = Yamux.new(conn)
  if handle:
    asyncSpawn muxer.handle()
  muxer

proc startTcp(
    reachability: NetworkReachability = NetworkReachability.Unknown
): Future[TcpTransport] {.async.} =
  let transport = TcpTransport.new(upgrade = Upgrade())
  await transport.start(@[TcpAutoAddressIP4])
  transport.networkReachability = reachability
  transport

proc tcpPort(address: MultiAddress): MultiAddress =
  address[multiCodec("tcp")].get()

const
  addressIP4 = "/ip4/127.0.0.1/tcp/0"
  addressIP6 = "/ip6/::/tcp/0"
  validWireAddresses = @["/ip4/127.0.0.1/tcp/1234", "/ip6/::1/tcp/1234"]
  validNonWireAddresses = @[
    "/dns/example.com/tcp/1234", "/dns4/example.com/tcp/1234",
    "/dns6/example.com/tcp/1234",
  ]
  invalidAddresses = @[
    "/ip4/127.0.0.1/udp/1234", # UDP instead of TCP
    "/ip4/127.0.0.1/tcp/1234/ws", # TCP with ws (should be handled by WsTransport)
    "/ip4/127.0.0.1/tcp/1234/wss", # TCP with wss (should be handled by WsTransport)
    "/ip4/127.0.0.1", # Missing port
  ]

suite "TCP transport":
  teardown:
    checkTrackers()

  # shared tests with other transports
  basicTransportTest(
    tcpTransProvider, addressIP4, validWireAddresses, validNonWireAddresses,
    invalidAddresses,
  )
  cancellationTransportTest(tcpTransProvider, addressIP4)
  upgradeCancellationTransportTest(tcpTransProvider, addressIP4)
  # tcp specific tests
  tcpTests()

  asyncTest "ephemeral dial does not use the listen port of an unreachable node":
    let
      client = tcpTransProvider()
      server = tcpTransProvider()
    await client.start(@[ma(addressIP4)])
    await server.start(@[ma(addressIP4)])
    defer:
      await allFutures(client.stop(), server.stop())
    client.networkReachability = NetworkReachability.NotReachable

    let listenPort = initTAddress(client.addrs[0]).get().port
    for ephemeral in [false, true, true]:
      let acceptFut = server.accept()
      let conn =
        if ephemeral:
          await client.dialEphemeral("", server.addrs[0])
        else:
          await client.dial("", server.addrs[0])
      let remote = await acceptFut
      let dialPort = initTAddress(remote.observedAddr.get()).get().port
      check (dialPort == listenPort) == not ephemeral
      await allFutures(conn.close(), remote.close())

suite "TCP transport: NotReachable dial":
  teardown:
    checkTrackers()

  asyncTest "a second dial to the same peer uses an ephemeral port":
    let server = await startTcp()
    let client = await startTcp(NotReachable)
    defer:
      await allFutures(client.stop(), server.stop())

    let conn1 = await client.dial(server.addrs[0])
    let accepted1 = await server.accept()
    check accepted1.observedAddr.get().tcpPort == client.addrs[0].tcpPort

    let conn2 = await client.dial(server.addrs[0])
    let accepted2 = await server.accept()
    check:
      not conn1.closed
      accepted2.observedAddr.get().tcpPort != client.addrs[0].tcpPort
      accepted2.observedAddr == conn2.localAddr

  asyncTest "a dial uses an ephemeral port when the listen address cannot be bound":
    when defined(windows):
      # On Windows, `ReusePort` lets a socket use the port of a different socket.
      skip()
    else:
      let server = await startTcp()
      let client = await startTcp(NotReachable)
      # This socket does not share its port.
      let holder = createStreamServer(initTAddress("127.0.0.1:0"))
      defer:
        await allFutures(client.stop(), server.stop(), holder.closeWait())

      # No network interface has the second address.
      for address in [ma(holder.localAddress()), ma("/ip4/192.0.2.1/tcp/4001")]:
        client.addrs = @[address]
        discard await client.dial(server.addrs[0])
        let accepted = await server.accept()
        check accepted.observedAddr.get().tcpPort != address.tcpPort

  asyncTest "a dial that the peer refuses is not tried again":
    when defined(windows):
      # Windows tries a refused connection again before it reports the failure.
      skip()
    else:
      let server = await startTcp()
      let serverAddress = server.addrs[0]
      await server.stop()
      let client = await startTcp(NotReachable)
      let dialFut = client.dial(serverAddress)

      # The OS refuses the connection while the event loop is stopped.
      # Then the server starts, and only a second connection can be successful.
      sleep(50)
      await server.start(@[serverAddress])
      defer:
        await allFutures(client.stop(), server.stop())

      expectMsgContains TcpTransportError, "refused":
        discard await dialFut

  asyncTest "a cancelled dial is not tried again":
    let server = await startTcp()
    let client = await startTcp(NotReachable)
    defer:
      await allFutures(client.stop(), server.stop())

    let dialFut = client.dial(server.addrs[0])
    await dialFut.cancelAndWait()
    check dialFut.cancelled()

suite "TCP transport: ipv4":
  teardown:
    checkTrackers()

  connectionTransportTest(tcpTransProvider, addressIP4)

suite "TCP transport: ipv6":
  teardown:
    checkTrackers()

  connectionTransportTest(tcpTransProvider, addressIP6)

suite "TCP transport: mplex":
  teardown:
    checkTrackers()

  streamTransportTest(
    tcpTransProvider, ma(addressIP4), Opt.some(ma(addressIP6)), mplexStreamProvider
  )

suite "TCP transport: yamux":
  teardown:
    checkTrackers()

  streamTransportTest(
    tcpTransProvider, ma(addressIP4), Opt.some(ma(addressIP6)), yamuxStreamProvider
  )
