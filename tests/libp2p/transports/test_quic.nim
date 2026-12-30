# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils]
import chronos, random, stew/byteutils
import lsquic
import
  ../../../libp2p/[
    transports/transport,
    transports/quictransport,
    transports/tls/certificate,
    upgrademngrs/upgrade,
    utils/future,
    utils/zeroqueue,
    muxers/muxer,
    protocols/ping,
    switch,
    multiaddress,
  ]
import
  ../../tools/[
    unittest,
    crypto as cryptoTools,
    futures,
    metrics_utils,
    multiaddress,
    stall_server,
    stream as streamTools,
    switch_builder,
    trackers,
  ]
import ./basic_tests
import ./cancellation_tests
import ./key_exchange_tests
import ./stream_tests
import ./utils

proc quicTransProvider(): Transport {.gcsafe, raises: [].} =
  QuicTransport.new(Upgrade(), PrivateKey.random(), rng())

proc streamProvider(conn: RawConn, handle: bool = true): Muxer {.raises: [].} =
  QuicMuxer.tryNew(conn).expect("valid QUIC connection")

proc openUdpSockets(): uint64 =
  let sockets = getTrackerCounter("datagram.transport")
  sockets.opened - sockets.closed

const
  addressIP4 = "/ip4/127.0.0.1/udp/0/quic-v1"
  addressIP6 = "/ip6/::1/udp/1234/quic-v1"
  validWireAddresses = @["/ip4/127.0.0.1/udp/1234/quic-v1", "/ip6/::1/udp/1234/quic-v1"]
  validNonWireAddresses = @["/dns/example.com/udp/1234/quic-v1"]
  invalidAddresses = @[
    "/ip4/127.0.0.1/udp/1234", # UDP without quic-v1
    "/ip4/127.0.0.1/tcp/1234/quic-v1", # Wrong transport (TCP instead of UDP)
    "/ip4/127.0.0.1/udp/1234/quic", # Legacy quic (not quic-v1)
  ]

suite "Quic transport":
  teardown:
    checkTrackers()

  test "muxer rejects a nil connection":
    check QuicMuxer.tryNew(RawConn(nil)).isErr()
    expect QuicTransportError:
      discard QuicMuxer.new(RawConn(nil))

  asyncTest "start fails and stays stopped when certificate generation fails":
    proc failingCertGenerator(
        kp: KeyPair
    ): CertificateX509 {.gcsafe, raises: [TLSCertificateError].} =
      raise newException(TLSCertificateError, "simulated certificate failure")

    let transport =
      QuicTransport.new(Upgrade(), PrivateKey.random(), rng(), failingCertGenerator)
    defer:
      await transport.stop()

    expect QuicTransportError:
      await transport.start(@[QuicAutoAddress])
    check not transport.running

  asyncTest "engine config is applied to listener and dial endpoints":
    let validListener = QuicTransport.new(
      Upgrade(),
      PrivateKey.random(),
      rng(),
      engineConfig = QuicEngineConfig(idleTimeout: Opt.some(0.seconds)),
    )
    defer:
      await validListener.stop()

    await validListener.start(@[QuicAutoAddress])
    check validListener.running

    let engineConfig = QuicEngineConfig(idleTimeout: Opt.some(601.seconds))
    let listener = QuicTransport.new(
      Upgrade(), PrivateKey.random(), rng(), engineConfig = engineConfig
    )
    defer:
      await listener.stop()

    expect QuicTransportError:
      await listener.start(@[QuicAutoAddress])

    let dialer = QuicTransport.new(
      Upgrade(), PrivateKey.random(), rng(), engineConfig = engineConfig
    )
    defer:
      await dialer.stop()

    # Dial endpoints are created lazily, so this validates config before network I/O.
    expect QuicTransportDialError:
      discard await dialer.dial("", ma("/ip4/127.0.0.1/udp/1/quic-v1"))

  basicTransportTest(
    quicTransProvider, addressIP4, validWireAddresses, validNonWireAddresses,
    invalidAddresses,
  )
  streamTransportTest(
    quicTransProvider, ma(addressIP4), Opt.some(ma(addressIP6)), streamProvider
  )
  cancellationTransportTest(quicTransProvider, addressIP4)
  keyExchangeTests()

  test "QUIC reset codes preserve direction priority and map out-of-range values":
    privateAccess(QuicStream)
    let native = lsquic.Stream()
    let stream = QuicStream(stream: native)
    check stream.remoteResetCode.isNone
    native.writeResetCode = Opt.some(0'u64)
    check stream.remoteResetCode == Opt.some(0'u32)
    native.readResetCode = Opt.some(uint32.high.uint64)
    check stream.remoteResetCode == Opt.some(uint32.high)
    native.readResetCode = Opt.some(1'u64 shl 32)
    check stream.remoteResetCode == Opt.some(0x1008'u32)

  asyncTest "remote reset fails pending reads and writes":
    let serverDone = newFuture[void]()
    let reading = newFuture[void]()

    proc serverHandler(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream, serverDone):
        var data: array[1, byte]
        await stream.readExactly(addr data[0], data.len)
        let pendingRead = stream.readOnce(addr data[0], data.len)
        reading.complete()
        expect LPStreamResetError:
          discard await pendingRead
        check stream.remoteResetCode == Opt.some(0x8ef53bcf'u32)
        expect LPStreamResetError:
          await stream.write(@[byte 2])

    proc clientHandler(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await stream.write(@[byte 1])
        await reading
        await stream.reset(0x8ef53bcf'u32)
        await serverDone

    await runSingleStreamScenario(
      @[ma(addressIP4)], quicTransProvider, streamProvider, serverHandler, clientHandler
    )

  asyncTest "reset after FIN wakes an idle peer waiting for stream closure":
    let serverDone = newFuture[void]()
    let receivedFin = newFuture[void]()

    proc serverHandler(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream, serverDone):
        var data: byte
        await stream.readExactly(addr data, 1)
        check (await stream.readOnce(addr data, 1)) == 0
        let joined = stream.join()
        check not joined.finished()
        receivedFin.complete()
        await joined
        check stream.remoteResetCode == Opt.some(42'u32)

    proc clientHandler(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await stream.write(@[byte 1])
        await stream.closeWrite()
        await receivedFin
        await stream.reset(42'u32)
        await serverDone

    await runSingleStreamScenario(
      @[ma(addressIP4)], quicTransProvider, streamProvider, serverHandler, clientHandler
    )

  asyncTest "dial retries after endpoint construction fails":
    for address in [addressIP4, "/ip6/::1/udp/0/quic-v1"]:
      let server = await createQuicTransport(
        isServer = true, addresses = @[MultiAddress.init(address).tryGet()]
      )
      defer:
        await server.stop()

      var failNext = true
      proc flakyCertGenerator(
          kp: KeyPair
      ): CertificateX509 {.gcsafe, raises: [TLSCertificateError].} =
        if failNext:
          failNext = false
          raise newException(TLSCertificateError, "simulated endpoint creation failure")
        generateX509(kp, encodingFormat = EncodingFormat.PEM)

      let client =
        QuicTransport.new(Upgrade(), PrivateKey.random(), rng(), flakyCertGenerator)
      defer:
        await client.stop()

      expect QuicTransportDialError:
        discard await client.dial("", server.addrs[0])
      check not failNext

      let acceptFut = server.accept()
      defer:
        await acceptFut.cancelAndWait()
      let clientConn = await client.dial("", server.addrs[0])
      let serverConn = await acceptFut
      check:
        not clientConn.closed()
        not serverConn.closed()
      await allFutures(clientConn.close(), serverConn.close())

  asyncTest "listener-role dial sends UDP hole-punch packets":
    let packetReceived =
      Future[int].Raising([CancelledError]).init("QUIC hole-punch packet received")

    proc receivePacket(
        transp: DatagramTransport, remote: TransportAddress
    ): Future[void] {.async: (raises: []).} =
      try:
        packetReceived.completeOnce(transp.getMessage().len)
      except chronos.TransportError:
        discard

    let receiver =
      newDatagramTransport(receivePacket, local = initTAddress("127.0.0.1:0"))
    defer:
      receiver.close()

    let puncher = await createQuicTransport(isServer = true)
    defer:
      await puncher.stop()

    let remoteAddr = MultiAddress
      .init("/ip4/127.0.0.1/udp/" & $receiver.localAddress().port & "/quic-v1")
      .tryGet()
    let punchFut = puncher.dial("", remoteAddr, Opt.none(PeerId), Direction.In)
    defer:
      await punchFut.cancelAndWait()

    check (await packetReceived) == QuicHolePunchPacketSize

  asyncTest "transport e2e - invalid cert - server":
    let server = await createQuicTransport(isServer = true, withInvalidCert = true)
    let serverTask = createServerAcceptConn(server)()
    defer:
      await serverTask.cancelAndWait()
      await server.stop()

    proc runClient() {.async.} =
      let client = await createQuicTransport()
      expect QuicTransportDialError:
        discard await client.dial("", server.addrs[0])
      await client.stop()

    await runClient()

  asyncTest "transport e2e - invalid cert - client":
    let server = await createQuicTransport(isServer = true)
    let serverTask = createServerAcceptConn(server)()
    defer:
      await serverTask.cancelAndWait()
      await server.stop()

    proc runClient() {.async.} =
      let client = await createQuicTransport(withInvalidCert = true)
      let conn = await client.dial("", server.addrs[0])
      # TODO:3606 expose CRYPTO_ERROR somehow in lsquic
      checkUntilTimeout:
        (cast[QuicSession](conn)).closed() == true
      await client.stop()

    await runClient()

  asyncTest "dial rejects mismatched peer ID":
    let serverPrivateKey = PrivateKey.random()
    let wrongPeerId = PeerId.random()
    let server = await createQuicTransport(
      isServer = true, privateKey = Opt.some(serverPrivateKey)
    )
    let client = await createQuicTransport()
    defer:
      await client.stop()
      await server.stop()

    let acceptFut = server.accept()
    defer:
      await acceptFut.cancelAndWait()

    expect QuicTransportDialError:
      discard await client.dial("", server.addrs[0], Opt.some(wrongPeerId))

    # Ensure there was no connection accepted on the server side.
    check await acceptFut.isBlockedAfter(200.milliseconds)

  asyncTest "should allow multiple local addresses":
    let server = await createQuicTransport(
      isServer = true, addresses = @[QuicAutoAddress, QuicAutoAddress]
    )
    defer:
      await server.stop()

    check:
      server.addrs.len == 2
      server.addrs[0] != server.addrs[1]
      extractPort(server.addrs[0]) > 0
      extractPort(server.addrs[1]) > 0

    # Dial to both addresses and verify connections are accepted
    let client1 = await createQuicTransport()
    let client2 = await createQuicTransport()
    defer:
      await allFutures(client1.stop(), client2.stop())

    let acceptFut1 = server.accept()
    let conn1 = await client1.dial("", server.addrs[0])
    let serverConn1 = await acceptFut1

    let acceptFut2 = server.accept()
    let conn2 = await client2.dial("", server.addrs[1])
    let serverConn2 = await acceptFut2

    check:
      not conn1.closed()
      not conn2.closed()
      not serverConn1.closed()
      not serverConn2.closed()

  asyncTest "dial reuses listener endpoint when available":
    let client = await createQuicTransport(isServer = true)
    let server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())

    let clientListenPort = extractPort(client.addrs[0])
    let acceptFut = server.accept()
    let clientConn = await client.dial("", server.addrs[0])
    let serverConn = await acceptFut
    defer:
      await allFutures(clientConn.close(), serverConn.close())

    check:
      clientConn.localAddr.isSome()
      serverConn.observedAddr.isSome()
      extractPort(clientConn.localAddr.get()) == clientListenPort
      extractPort(serverConn.observedAddr.get()) == clientListenPort

  asyncTest "dial uses dial-only endpoint with multiple listener matches":
    let client = await createQuicTransport(
      isServer = true, addresses = @[QuicAutoAddress, QuicAutoAddress]
    )
    let server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())

    var clientListenPorts: seq[int]
    for addr in client.addrs:
      clientListenPorts.add(extractPort(addr))

    let acceptFut = server.accept()
    let clientConn = await client.dial("", server.addrs[0])
    let serverConn = await acceptFut
    defer:
      await allFutures(clientConn.close(), serverConn.close())

    check:
      client.addrs.len == 2
      clientConn.localAddr.isSome()
      serverConn.observedAddr.isSome()
      extractPort(serverConn.observedAddr.get()) ==
        extractPort(clientConn.localAddr.get())
      extractPort(serverConn.observedAddr.get()) notin clientListenPorts

  asyncTest "dial without listener uses dial-only endpoint":
    let server = await createQuicTransport(isServer = true)
    let client = await createQuicTransport()
    defer:
      await allFutures(client.stop(), server.stop())

    let acceptFut = server.accept()
    let clientConn = await client.dial("", server.addrs[0])
    let serverConn = await acceptFut
    defer:
      await allFutures(clientConn.close(), serverConn.close())

    check:
      client.addrs.len == 0
      clientConn.localAddr.isSome()
      serverConn.observedAddr.isSome()
      extractPort(serverConn.observedAddr.get()) ==
        extractPort(clientConn.localAddr.get())

  asyncTest "dual-stack dialer reuses the matching-family listener":
    # Dialing from the listener endpoint makes the remote observe the listen port.
    # Port reuse and DCUtR hole punching depend on that.
    let dialer = await createQuicTransport(
      isServer = true, addresses = @[QuicAutoAddressIP4, QuicAutoAddressIP6]
    )
    let server =
      await createQuicTransport(isServer = true, addresses = @[QuicAutoAddressIP6])
    defer:
      await allFutures(dialer.stop(), server.stop())

    let dialerIPv6Port = extractPort(dialer.addrs.addrByFamily(IP6))

    let acceptFut = server.accept()
    let dialerConn = await dialer.dial("", server.addrs[0])
    let serverConn = await acceptFut
    defer:
      await allFutures(dialerConn.close(), serverConn.close())

    check:
      serverConn.observedAddr.isSome()
      # same port as the IPv6 listener means that listener was reused
      extractPort(serverConn.observedAddr.get()) == dialerIPv6Port

  asyncTest "dial uses an IPv6 dial-only endpoint when only an IPv4 listener exists":
    # An IPv4 socket cannot carry an IPv6 dial, so the IPv4 listener cannot be
    # reused and a separate IPv6 dial-only endpoint has to be opened.
    let dialer =
      await createQuicTransport(isServer = true, addresses = @[QuicAutoAddressIP4])
    let server =
      await createQuicTransport(isServer = true, addresses = @[QuicAutoAddressIP6])
    defer:
      await allFutures(dialer.stop(), server.stop())

    let dialerIPv4Port = extractPort(dialer.addrs[0])

    let acceptFut = server.accept()
    let dialerConn = await dialer.dial("", server.addrs[0])
    let serverConn = await acceptFut
    defer:
      await allFutures(dialerConn.close(), serverConn.close())

    check:
      dialer.addrs.len == 1
      serverConn.observedAddr.isSome()
      # a different port than the IPv4 listener means a separate endpoint was used
      extractPort(serverConn.observedAddr.get()) != dialerIPv4Port

  asyncTest "ephemeral dial uses a new socket that closes with the connection":
    let client = await createQuicTransport(isServer = true)
    let server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())
    let openSockets = openUdpSockets()

    proc dialServer(): Future[(RawConn, RawConn)] {.async.} =
      let acceptFut = server.accept()
      let clientConn = await client.dialEphemeral("", server.addrs[0])
      (clientConn, await acceptFut)

    let
      (firstConn, firstRemote) = await dialServer()
      (secondConn, secondRemote) = await dialServer()
      firstPort = extractPort(firstRemote.observedAddr.get())
      secondPort = extractPort(secondRemote.observedAddr.get())
    check:
      firstPort == extractPort(firstConn.localAddr.get())
      secondPort == extractPort(secondConn.localAddr.get())
      firstPort != extractPort(client.addrs[0])
      secondPort != extractPort(client.addrs[0])
      firstPort != secondPort
      openUdpSockets() == openSockets + 2

    await firstConn.close()
    check:
      openUdpSockets() == openSockets + 1
      firstRemote.closed
      not secondRemote.closed

    await secondConn.close()
    check openUdpSockets() == openSockets
    await allFutures(firstRemote.close(), secondRemote.close())

  asyncTest "remote close of an ephemeral dial closes its socket":
    let client = await createQuicTransport()
    let server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())
    let openSockets = openUdpSockets()

    let acceptFut = server.accept()
    let clientConn = await client.dialEphemeral("", server.addrs[0])
    let serverConn = await acceptFut
    let muxer = await client.upgrade(clientConn, Opt.none(PeerId))
    defer:
      await muxer.close()

    await serverConn.close()
    await clientConn.join()
    check openUdpSockets() == openSockets

  asyncTest "failed ephemeral dial closes its socket":
    let client = await createQuicTransport()
    let server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())
    let openSockets = openUdpSockets()

    expect QuicTransportDialError:
      discard await client.dialEphemeral("", server.addrs[0], Opt.some(PeerId.random()))
    check openUdpSockets() == openSockets

  asyncTest "ephemeral dial cancelled at any point leaves no socket open":
    let client = await createQuicTransport()
    let server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())
    let openSockets = openUdpSockets()

    proc cancelAfter(delay: Duration) {.async.} =
      let dialFut = client.dialEphemeral("", server.addrs[0])
      # The delays are samples of the time that a handshake takes.
      await sleepAsync(delay) #nolint
      await dialFut.cancelAndWait()
      if dialFut.completed():
        await dialFut.value().close()

    await allFuturesRaising((0 ..< 20).mapIt(cancelAfter(it.milliseconds)))
    check openUdpSockets() == openSockets

  asyncTest "stop closes the sockets of ephemeral dials":
    let client = await createQuicTransport()
    let server = await createQuicTransport(isServer = true)
    let stallServer = startQuicStallServer()
    defer:
      await allFutures(server.stop(), stallServer.stop())
    let openSockets = openUdpSockets()

    let conn = await client.dialEphemeral("", server.addrs[0])
    let stalledDial = client.dialEphemeral("", stallServer.address)
    await stallServer.waitContacted()
    # The close of `conn` takes longer than this dial needs to connect.
    let connectingDial = client.dialEphemeral("", server.addrs[0])
    check openUdpSockets() == openSockets + 3

    await client.stop()
    check:
      openUdpSockets() == openSockets
      conn.closed
    await allFutures(stalledDial, connectingDial)
    check:
      stalledDial.error of QuicTransportDialError
      connectingDial.error of QuicTransportDialError

  asyncTest "stop ends when a dial connects while an ephemeral connection closes":
    let client = await createQuicTransport()
    let server = await createQuicTransport(isServer = true)
    defer:
      await server.stop()
    let openSockets = openUdpSockets()

    discard await client.dialEphemeral("", server.addrs[0])
    let dialFut = client.dial("", server.addrs[0])
    let stopFut = client.stop()
    let conn = await dialFut
    check not stopFut.finished()

    # A `stop` that waits for `conn` does not end, and a cancel does not end it.
    await stopFut
    check:
      openUdpSockets() == openSockets
      conn.closed
    await conn.close()

  asyncTest "stop waits for the socket of a cancelled ephemeral dial":
    let client = await createQuicTransport()
    let stallServer = startQuicStallServer()
    defer:
      await stallServer.stop()
    let openSockets = openUdpSockets()

    let cancelling = client.dialEphemeral("", stallServer.address).cancelAndWait()
    # Let the dial start closing its socket before `stop` runs.
    # The socket stays open longer than this delay.
    await sleepAsync(10.milliseconds) #nolint
    await client.stop()
    check openUdpSockets() == openSockets
    await cancelling

  asyncTest "stop or cancel as an ephemeral dial connects leaves no socket open":
    let server = await createQuicTransport(isServer = true)
    defer:
      await server.stop()
    let openSockets = openUdpSockets()

    proc interrupt(depth: int, stops: bool) {.async.} =
      # Each inner future completes before its parent.
      # Its callback runs after the socket connects and before the dial returns.
      let client = await createQuicTransport()
      let dialFut = client.dialEphemeral("", server.addrs[0])
      var inner = FutureBase(dialFut)
      for _ in 0 ..< depth:
        if not inner.internalChild.isNil():
          inner = inner.internalChild
      let interrupted = newFuture[void]()
      inner.addCallback proc(_: pointer) {.gcsafe, raises: [].} =
        if stops:
          client.stop().addCallback proc(_: pointer) {.gcsafe, raises: [].} =
            interrupted.complete()
        else:
          dialFut.cancelSoon()
          interrupted.complete()
      await interrupted

      await allFutures(dialFut)
      if stops:
        # At depths 0 and 1 the dial is complete before `stop` starts.
        # At the other depths, the caller must not get a connection.
        check dialFut.completed() == (depth <= 1)
      elif dialFut.completed():
        await dialFut.value().close()

    var interrupts: seq[Future[void]]
    for depth in 0 .. 4:
      interrupts.add([interrupt(depth, stops = true), interrupt(depth, stops = false)])
    await allFuturesRaising(interrupts)
    check openUdpSockets() == openSockets

  asyncTest "ephemeral dials and listeners share one certificate":
    var generated = 0
    proc countingCertGenerator(
        kp: KeyPair
    ): CertificateX509 {.gcsafe, raises: [TLSCertificateError].} =
      generated.inc()
      generateX509(kp, encodingFormat = EncodingFormat.PEM)

    let
      client =
        QuicTransport.new(Upgrade(), PrivateKey.random(), rng(), countingCertGenerator)
      server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())

    # Each socket closes before the next dial, so the config must outlive its endpoint.
    for _ in 0 ..< 3:
      let acceptFut = server.accept()
      let conn = await client.dialEphemeral("", server.addrs[0])
      let remote = await acceptFut
      await allFutures(conn.close(), remote.close())
    await client.start(@[QuicAutoAddress])
    let acceptFut = server.accept()
    let conn = await client.dial("", server.addrs[0])
    let remote = await acceptFut
    await allFutures(conn.close(), remote.close())
    check generated == 1

  asyncTest "ephemeral dials above the limit are refused":
    let
      client =
        QuicTransport.new(Upgrade(), PrivateKey.random(), rng(), maxEphemeralDials = 2)
      server = await createQuicTransport(isServer = true)
      stallServer = startQuicStallServer()
    defer:
      await allFutures(client.stop(), server.stop(), stallServer.stop())
    let openSockets = openUdpSockets()

    let stalled = (0 ..< 2).mapIt(client.dialEphemeral("", stallServer.address))
    check openUdpSockets() == openSockets + 2
    let refused = client.dialEphemeral("", server.addrs[0])
    check:
      refused.failed()
      refused.error of QuicTransportDialError
      openUdpSockets() == openSockets + 2

    # A dial that ends gives its place to the next one.
    await stalled[0].cancelAndWait()
    let conn = await client.dialEphemeral("", server.addrs[0])

    # A connection that is open is not a dial in progress.
    let next = client.dialEphemeral("", stallServer.address)
    check not next.finished()

    await allFutures(next.cancelAndWait(), stalled[1].cancelAndWait(), conn.close())
    check openUdpSockets() == openSockets

  asyncTest "ephemeral dial is refused from the start of stop until the next start":
    let
      client = await createQuicTransport(isServer = true)
      server = await createQuicTransport(isServer = true)
    defer:
      await allFutures(client.stop(), server.stop())

    let stopFut = client.stop()
    let whileStopping = client.dialEphemeral("", server.addrs[0])
    check:
      whileStopping.failed()
      whileStopping.error of TransportClosedError
    await stopFut
    expect TransportClosedError:
      discard await client.dialEphemeral("", server.addrs[0])

    await client.start(@[QuicAutoAddress])
    let conn = await client.dialEphemeral("", server.addrs[0])
    check not conn.closed
    await conn.close()

  asyncTest "ephemeral dial that times out leaves no socket open":
    let
      client = await createQuicTransport()
      stallServer = startQuicStallServer()
    defer:
      await allFutures(client.stop(), stallServer.stop())
    let openSockets = openUdpSockets()

    let dialFut = client.dialEphemeral("", stallServer.address)
    await stallServer.waitContacted()
    # Start the deadline only once the handshake is in flight.
    let deadline = sleepAsync(100.milliseconds) #nolint
    expect AsyncTimeoutError:
      discard await dialFut.wait(deadline)
    check openUdpSockets() == openSockets

  asyncTest "server not accepting":
    let server = await createQuicTransport(isServer = true)
    # intentionally not calling createServerAcceptConn as server should not accept
    defer:
      await server.stop()

    proc runClient() {.async.} =
      # client should be able to write even when server has not accepted
      let client = await createQuicTransport()
      let conn = await client.dial("", server.addrs[0])
      let muxer = QuicMuxer.new(conn)
      let stream = await muxer.newStream()
      await stream.write("client")
      await client.stop()

    await runClient()

  asyncTest "peer ID extraction from certificate":
    # Create server with known private key
    let serverPrivateKey = PrivateKey.random()
    let expectedPeerId = PeerId.init(serverPrivateKey).tryGet()

    let server = await createQuicTransport(
      isServer = true, privateKey = Opt.some(serverPrivateKey)
    )
    let client = await createQuicTransport()

    let acceptFut = server.accept()
    let clientConn = await client.dial("", server.addrs[0])
    let serverConn = await acceptFut

    # Upgrade without providing peer ID - should extract from certificate
    let muxer = await client.upgrade(clientConn, Opt.none(PeerId))
    check muxer.connection.peerId == expectedPeerId

    # Upgrade with explicit peer ID - should use the provided value
    let serverMuxer = await server.upgrade(serverConn, Opt.some(expectedPeerId))
    check serverMuxer.connection.peerId == expectedPeerId

    await client.stop()
    await server.stop()

  asyncTest "accept on stopped transport":
    let server = await createQuicTransport(isServer = true)
    await server.stop()

    expect QuicTransportAcceptStopped:
      discard await server.accept()

  asyncTest "remote connection close closes the dialer's session":
    let server = await createQuicTransport(isServer = true)
    let client = await createQuicTransport()
    defer:
      await client.stop()
      await server.stop()

    let acceptFut = server.accept()
    let clientConn = await client.dial("", server.addrs[0])
    let serverConn = await acceptFut

    # what the switch does when the incoming connection limit is reached
    await serverConn.close()

    check serverConn.closed
    checkUntilTimeout:
      clientConn.closed

  asyncTest "stream idle timeout resets only the idle stream":
    let server = await createQuicTransport(
      isServer = true, inTimeout = 2.seconds, outTimeout = 3.seconds
    )
    let client =
      await createQuicTransport(inTimeout = 4.seconds, outTimeout = 100.milliseconds)

    let acceptFut = server.accept()
    let clientConn = await client.dial("", server.addrs[0])
    let serverConn = await acceptFut
    let clientMuxer = QuicMuxer.new(clientConn)
    let serverMuxer = QuicMuxer.new(serverConn)
    let inboundTimeout = newFuture[Duration]()

    proc echo(stream: MuxedStream) {.async: (raises: []).} =
      if not inboundTimeout.finished:
        inboundTimeout.complete(stream.timeout)

      try:
        var data: array[1, byte]
        while true:
          let read = await stream.readOnce(addr data[0], data.len)
          if read == 0:
            break
          await stream.write(@[data[0]])
          if data[0] == 2:
            break
      except CancelledError, LPStreamError:
        discard
      finally:
        await stream.close()

    serverMuxer.streamHandler = echo
    let serverHandle = serverMuxer.handle()

    defer:
      await clientMuxer.close()
      await serverMuxer.close()
      await allFutures(clientConn.close(), serverConn.close())
      await client.stop()
      await server.stop()
      await serverHandle

    let idleStream = await clientMuxer.newStream()
    check idleStream.timeout == 100.milliseconds

    for _ in 0 ..< 4:
      await idleStream.write(@[byte 1])
      await sleepAsync(60.milliseconds)
      check not idleStream.closed

    check (await inboundTimeout) == 2.seconds
    await idleStream.join()
    check idleStream.wasResetLocally

    # The stream timeout must not close the containing QUIC connection.
    let activeStream = await clientMuxer.newStream()
    await activeStream.write(@[byte 2])

    var response: array[1, byte]
    await activeStream.readExactly(addr response[0], response.len)
    check response[0] == 2
    await activeStream.close()

type ConnectedMuxers = ref object
  client, server: QuicTransport
  clientMuxer, serverMuxer: Muxer

proc connectMuxers(
    serverHandler: muxer.StreamHandler, clientTimeout = DefaultChanTimeout
): Future[ConnectedMuxers] {.async.} =
  ## Connects a client to a server that runs `serverHandler` for each stream.
  let server = await createQuicTransport(isServer = true)
  let client =
    await createQuicTransport(inTimeout = clientTimeout, outTimeout = clientTimeout)
  let accepting = server.accept()
  let dialed = await client.dial("", server.addrs[0])
  let clientMuxer = await client.upgrade(dialed, Opt.none(PeerId))
  let serverMuxer = await server.upgrade(await accepting, Opt.none(PeerId))
  serverMuxer.streamHandler = serverHandler
  ConnectedMuxers(
    client: client, server: server, clientMuxer: clientMuxer, serverMuxer: serverMuxer
  )

proc close(muxers: ConnectedMuxers) {.async.} =
  await muxers.clientMuxer.close()
  await muxers.serverMuxer.close()
  await allFutures(muxers.client.stop(), muxers.server.stop())

proc native(stream: MuxedStream): lsquic.Stream =
  privateAccess(QuicStream)
  QuicStream(stream).stream

proc isReleased(stream: MuxedStream): bool =
  ## True after the engine frees the native stream and `stream` ends with it.
  stream.native.closedByEngine and stream.closeEvent.isSet()

proc released(stream: MuxedStream): Future[bool] {.async.} =
  ## Waits for the end of the native stream and of `stream`.
  await stream.native.closed.wait()
  await stream.closeEvent.wait()
  stream.isReleased()

proc patternData(size: int): seq[byte] =
  ## Data in which a lost, repeated or moved part changes the content.
  newSeqWith(size, byte(rand(255)))

proc readToEnd(stream: MuxedStream, chunkSize = 1000): Future[seq[byte]] =
  stream.readStreamByChunkTillEOF(chunkSize)

proc ended(closing: Future[void]) {.async.} =
  ## `closeWithEOF` hides the cancel at the test timeout.
  ## Thus a test that awaits it can pass after a hang.
  ## `join` does not hide the cancel.
  await closing.join()

proc holdStream(stream: MuxedStream) {.async: (raises: []).} =
  ## A peer that sends nothing and does not end the stream.
  noExceptionWithStreamClose(stream):
    await waitForCancellation()

suite "Quic stream close":
  teardown:
    checkTrackers()
    checkTracker("QuicStream")
    checkTracker("QuicSession")

  asyncTest "close after an exchange releases the stream on both sides":
    # No side reads after its close, so no side reads the end of the other side.
    var accepted: MuxedStream
    proc echo(stream: MuxedStream) {.async: (raises: []).} =
      accepted = stream
      noExceptionWithStreamClose(stream):
        await stream.write(await stream.readExactlyAsStr(4))

    let muxers = await connectMuxers(echo)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    check (await stream.readExactlyAsStr(4)) == "ping"
    await stream.close()

    check await stream.released()
    check await accepted.released()
    check:
      not stream.wasResetLocally
      not accepted.wasResetLocally
      muxers.clientMuxer.getStreams().len == 0
      muxers.serverMuxer.getStreams().len == 0

  asyncTest "each stream of 250 pings on one connection is released":
    var streams: seq[MuxedStream]
    let ping = Ping.new(rng = rng())
    proc servePing(stream: MuxedStream) {.async: (raises: []).} =
      streams.add(stream)
      noExceptionWithStreamClose(stream):
        await ping.handler(stream, PingCodec)

    let muxers = await connectMuxers(servePing)
    defer:
      await muxers.close()

    for _ in 0 ..< 250:
      let stream = await muxers.clientMuxer.newStream()
      streams.add(stream)
      discard await ping.ping(stream)
      await stream.close()

    check streams.len == 500
    for stream in streams:
      check await stream.released()

  asyncTest "each stream of 250 dials between switches is released":
    # The switch wraps the QUIC stream when it knows the protocols of the peer.
    let ping = Ping.new(rng = rng())
    let server = makeStandardSwitch(QuicAutoAddress)
    server.mount(ping)
    let client = makeStandardSwitch(QuicAutoAddress)
    await allFutures(server.start(), client.start())
    defer:
      await allFutures(server.stop(), client.stop())
    await client.connect(server.peerId, server.peerInfo.addrs)

    var streams: seq[MuxedStream]
    var wrapped: int
    for _ in 0 ..< 250:
      let stream = await client.dial(server.peerId, PingCodec)
      discard await ping.ping(stream)
      await stream.close()
      if stream of QuicStream:
        streams.add(stream)
      else:
        wrapped.inc()
        streams.add(stream.getWrapped())

    check wrapped > 0
    for stream in streams:
      check await stream.released()

  asyncTest "close releases the stream of a silent peer at the idle timeout":
    let muxers = await connectMuxers(holdStream, clientTimeout = 200.milliseconds)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    check not stream.isReleased()

    check await stream.released()
    check:
      stream.wasResetLocally
      muxers.clientMuxer.getStreams().len == 0

  asyncTest "closeWrite keeps the read side open until the peer ends the stream":
    proc replyAfterEnd(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        check (await stream.readToEnd()) == "request".toBytes()
        await stream.write("reply 1")
        await stream.write("reply 2")

    let muxers = await connectMuxers(replyAfterEnd)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("request")
    await stream.closeWrite()

    check (await stream.readExactlyAsStr(7)) == "reply 1"
    check:
      not stream.closed
      not stream.native.closed.isSet()
    check (await stream.readExactlyAsStr(7)) == "reply 2"

    var data: byte
    check (await stream.readOnce(addr data, 1)) == 0
    await stream.native.closed.wait()

    await stream.close()
    check stream.isReleased()

  asyncTest "closeWithEOF returns at the end of the peer and releases the stream":
    proc echo(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await stream.write(await stream.readExactlyAsStr(4))

    let muxers = await connectMuxers(echo)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    check (await stream.readExactlyAsStr(4)) == "ping"
    await stream.closeWithEOF().ended()

    check stream.atEof
    check await stream.released()
    check not stream.wasResetLocally

  asyncTest "closeWithEOF releases the stream after unexpected data":
    proc sendMore(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        discard await stream.readExactlyAsStr(4)
        await stream.write("more data than closeWithEOF reads")

    let muxers = await connectMuxers(sendMore)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.closeWithEOF().ended()

    check await stream.released()
    check not stream.wasResetLocally

  asyncTest "a cancelled closeWithEOF releases the stream when the peer closes":
    let peerCanClose = newAsyncEvent()
    proc closeLater(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await peerCanClose.wait()

    let muxers = await connectMuxers(closeLater)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    let closing = stream.closeWithEOF()
    check not closing.finished()
    await closing.cancelAndWait()
    check not stream.isReleased()

    peerCanClose.fire()
    check await stream.released()
    check not stream.wasResetLocally

  asyncTest "retire releases the stream of a silent peer":
    let muxers = await connectMuxers(holdStream)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.retire(50.milliseconds).ended()

    check stream.wasResetLocally
    check await stream.released()

  asyncTest "a peer reset after close releases the stream":
    let peerCanReset = newAsyncEvent()
    proc resetLater(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await peerCanReset.wait()
        await stream.reset(7'u32)

    let muxers = await connectMuxers(resetLater)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    peerCanReset.fire()

    check await stream.released()
    check:
      not stream.wasResetLocally
      stream.remoteResetCode == Opt.some(7'u32)

  asyncTest "reset after close stops the peer with the reset code":
    let peerSawEnd = newAsyncEvent()
    let peerStopped = newFuture[Opt[uint32]]()
    proc waitForReset(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        check (await stream.readToEnd()) == "ping".toBytes()
        peerSawEnd.fire()
        await stream.join()
        peerStopped.complete(stream.remoteResetCode)

    let muxers = await connectMuxers(waitForReset)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    await peerSawEnd.wait()
    await stream.reset(42'u32)

    check:
      stream.wasResetLocally
      stream.closeEvent.isSet()
      (await peerStopped) == Opt.some(42'u32)
    check await stream.released()

  asyncTest "join of a closed stream waits for the end of the peer":
    let peerCanClose = newAsyncEvent()
    proc closeLater(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await peerCanClose.wait()

    let muxers = await connectMuxers(closeLater)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    let joined = stream.join()
    check await joined.isBlockedAfter(100.milliseconds)

    peerCanClose.fire()
    await joined
    check stream.closeEvent.isSet()

  asyncTest "data that arrives after close can be read to its end":
    # The reader starts late, and there is more data than the stream keeps in memory.
    let reply = patternData(300_000)
    let replySent = newFuture[void]()
    proc replyAfterEnd(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream, replySent):
        check (await stream.readToEnd()) == "request".toBytes()
        await stream.write(reply)

    let muxers = await connectMuxers(replyAfterEnd)
    defer:
      await muxers.close()

    let received = libp2p_network_bytes.metricValue(["in"])
    let stream = await muxers.clientMuxer.newStream()
    await stream.write("request")
    await stream.close()
    await replySent
    check (await stream.readToEnd()) == reply

    check await stream.released()
    check:
      not stream.wasResetLocally
      libp2p_network_bytes.metricValue(["in"]) ==
        received + float64("request".len + reply.len)

  asyncTest "data and its end stay readable after the stream is released":
    proc replyAfterEnd(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        check (await stream.readToEnd()) == "request".toBytes()
        await stream.write("reply")

    let muxers = await connectMuxers(replyAfterEnd)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("request")
    await stream.close()
    check await stream.released()

    check (await stream.readToEnd()) == "reply".toBytes()

  asyncTest "a closed stream that no one reads takes the limit of data and the end":
    const limit = 64 * 1024 # `MaxUnreadBytes`
    let reply = patternData(limit)
    var endLate: bool
    let peerCanClose = newAsyncEvent()
    proc replyLimit(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        check (await stream.readToEnd()) == "request".toBytes()
        await stream.write(reply)
        if endLate:
          await peerCanClose.wait()

    privateAccess(QuicStream)
    for late in [false, true]:
      endLate = late
      let muxers = await connectMuxers(replyLimit)
      defer:
        await muxers.close()

      let stream = await muxers.clientMuxer.newStream()
      await stream.write("request")
      await stream.close()
      if late:
        # The end comes when `unread` is already full.
        let qs = QuicStream(stream)
        while qs.unread.len < limit and not qs.drained:
          qs.unreadChanged.clear()
          await qs.unreadChanged.wait()
        peerCanClose.fire()

      check await stream.released()
      check:
        not stream.wasResetLocally
        (await stream.readToEnd()) == reply

  asyncTest "a read of the exact reply after close releases the stream":
    # The caller knows the size of the reply, so it does not read the end of the peer.
    let reply = patternData(300_000)
    proc replyAfterEnd(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        check (await stream.readToEnd()) == "request".toBytes()
        await stream.write(reply)

    let muxers = await connectMuxers(replyAfterEnd)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("request")
    await stream.close()
    var data = newSeq[byte](reply.len)
    await stream.readExactly(addr data[0], data.len)
    check data == reply

    check await stream.released()
    check not stream.wasResetLocally

  asyncTest "a local reset after close ends a read that waits":
    let muxers = await connectMuxers(holdStream)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    var data: byte
    let reading = stream.readOnce(addr data, 1)
    check not reading.finished()

    await stream.reset()
    expect LPStreamClosedError:
      discard await reading
    check await stream.released()

  asyncTest "a peer reset after close drops the data that no read took":
    let peerCanReset = newAsyncEvent()
    proc replyThenReset(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await stream.write("reply")
        await peerCanReset.wait()
        await stream.reset()

    let muxers = await connectMuxers(replyThenReset)
    defer:
      await muxers.close()

    privateAccess(QuicStream)
    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    let qs = QuicStream(stream)
    while qs.unread.len < 5 and not qs.drained:
      qs.unreadChanged.clear()
      await qs.unreadChanged.wait()
    check qs.unread.len == 5

    peerCanReset.fire()
    check await stream.released()
    expect LPStreamResetError:
      discard await stream.readExactlyAsStr(5)

  asyncTest "a read that waits at close gets the data before a later read":
    let peerCanReply = newAsyncEvent()
    proc replyLater(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await peerCanReply.wait()
        await stream.write("firstlater")

    let muxers = await connectMuxers(replyLater)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    let first = stream.readExactlyAsStr(5)
    await stream.close()
    check not first.finished()

    peerCanReply.fire()
    check (await first) == "first"
    check (await stream.readToEnd()) == "later".toBytes()
    check await stream.released()

  asyncTest "the native stream has one reader when a read waits at close":
    let peerCanReply = newAsyncEvent()
    proc replyTwice(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await peerCanReply.wait()
        await stream.write("first")
        await stream.write("second")

    let muxers = await connectMuxers(replyTwice)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    var data: array[5, byte]
    let reading = stream.readOnce(addr data[0], data.len)
    await stream.close()
    privateAccess(AsyncLock)
    check:
      not reading.finished()
      # `drain` must not wait behind the read for the native stream.
      stream.native.readLock.waiters.len == 0

    peerCanReply.fire()
    check:
      (await reading) == data.len
      data == "first".toBytes()
      (await stream.readToEnd()) == "second".toBytes()
      await stream.released()
      not stream.wasResetLocally

  asyncTest "a read that waits at close and is cancelled does not stop the release":
    let peerCanClose = newAsyncEvent()
    proc closeLater(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        await peerCanClose.wait()

    let muxers = await connectMuxers(closeLater)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    var data: byte
    let reading = stream.readOnce(addr data, 1)
    await stream.close()
    await reading.cancelAndWait()
    check reading.cancelled()

    peerCanClose.fire()
    check await stream.released()
    check not stream.wasResetLocally

  asyncTest "reads after close keep the stream open for longer than the idle timeout":
    const count = 25
    proc sendSlowly(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        for i in 0 ..< count:
          await stream.write(@[byte(i)])
          # The peer is slow, but it is faster than the idle timeout.
          await sleepAsync(100.milliseconds) #nolint

    let muxers = await connectMuxers(sendSlowly, clientTimeout = 1.seconds)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()
    check (await stream.readToEnd()) == toSeq(0'u8 ..< count.uint8)
    check await stream.released()
    check not stream.wasResetLocally

  asyncTest "data from the peer does not keep a closed stream open":
    let peerStopped = newFuture[void]()
    proc sendForever(stream: MuxedStream) {.async: (raises: []).} =
      try:
        while true:
          await stream.write("x")
          # The peer sends small parts, so `unread` does not become full.
          await sleepAsync(10.milliseconds) #nolint
      except CancelledError, LPStreamError:
        discard
      finally:
        await stream.close()
        peerStopped.complete()

    let muxers = await connectMuxers(sendForever, clientTimeout = 200.milliseconds)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()

    await peerStopped
    check stream.wasResetLocally
    check await stream.released()

  asyncTest "a closed stream does not take unlimited data from the peer":
    let peerWrote = newFuture[bool]()
    proc sendTooMuch(stream: MuxedStream) {.async: (raises: []).} =
      try:
        await stream.write(newData(16 * 1024 * 1024))
        peerWrote.complete(true)
      except CancelledError, LPStreamError:
        peerWrote.complete(false)
      finally:
        await stream.close()

    let muxers = await connectMuxers(sendTooMuch, clientTimeout = 500.milliseconds)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    await stream.close()

    check not (await peerWrote)
    check stream.wasResetLocally
    check await stream.released()

  asyncTest "muxer close ends open streams and streams that wait for the peer":
    var accepted: seq[MuxedStream]
    let bothAccepted = newAsyncEvent()
    proc acceptOnly(stream: MuxedStream) {.async: (raises: []).} =
      noExceptionWithStreamClose(stream):
        accepted.add(stream)
        if accepted.len == 2:
          bothAccepted.fire()
        await waitForCancellation()

    for closeClient in [true, false]:
      accepted.setLen(0)
      bothAccepted.clear()
      let muxers = await connectMuxers(acceptOnly)
      defer:
        await muxers.close()

      var opened: seq[MuxedStream]
      for _ in 0 ..< 2:
        let stream = await muxers.clientMuxer.newStream()
        await stream.write("data that the server does not read")
        opened.add(stream)
      await bothAccepted.wait()
      # On the side that closes, one stream is open and the other waits for the peer.
      if closeClient:
        await opened[1].close()
      else:
        await accepted[1].close()
      check:
        (opened & accepted).allIt(not it.isReleased())
        muxers.clientMuxer.getStreams().len == 2
        muxers.serverMuxer.getStreams().len == 2

      let (muxer, streams) =
        if closeClient:
          (muxers.clientMuxer, opened)
        else:
          (muxers.serverMuxer, accepted)
      # This closes only the session.
      # `muxer.close` also waits for the handlers.
      # That wait hides a stream that ends after its session.
      privateAccess(QuicSession)
      privateAccess(lsquic.Connection)
      await muxer.connection.close()
      check:
        streams.allIt(it.closed and it.closeEvent.isSet() and it.native.closed.isSet())
        muxer.getStreams().len == 0
      await allFutures(
        QuicSession(muxers.clientMuxer.connection).connection.closed,
        QuicSession(muxers.serverMuxer.connection).connection.closed,
      )
      check (opened & accepted).allIt(it.native.closedByEngine)

  asyncTest "a reset and a session close wait for the end of a stream that closes":
    privateAccess(QuicStream)
    privateAccess(QuicSession)
    privateAccess(lsquic.Connection)
    for resetStream in [true, false]:
      let muxers = await connectMuxers(holdStream)
      defer:
        await muxers.close()

      let stream = await muxers.clientMuxer.newStream()
      await stream.write("ping")
      let closing = stream.close()
      # There is no `await` after `close`, so this is its state at its first wait.
      let finishing = QuicStream(stream).finishFut
      require not finishing.isNil
      check not finishing.finished()

      let session = QuicSession(muxers.clientMuxer.connection)
      if resetStream:
        await stream.reset()
      else:
        await session.close()
      check:
        finishing.finished()
        stream.closeEvent.isSet()
        muxers.clientMuxer.getStreams().len == 0

      await closing
      if not resetStream:
        await session.connection.closed
      check await stream.released()

  asyncTest "muxer close ends a closeWithEOF that waits for the peer":
    let muxers = await connectMuxers(holdStream)
    defer:
      await muxers.close()

    let stream = await muxers.clientMuxer.newStream()
    await stream.write("ping")
    let closing = stream.closeWithEOF()
    check not closing.finished()

    await muxers.clientMuxer.close()
    await closing.ended()
    check stream.closeEvent.isSet()
    check await stream.released()

  when defined(libp2p_agents_metrics):
    asyncTest "a read that ends after the muxer close does not count the peer again":
      const agent = "late-read"
      proc echo(stream: MuxedStream) {.async: (raises: []).} =
        noExceptionWithStreamClose(stream):
          await stream.write(await stream.readExactlyAsStr(4))

      let muxers = await connectMuxers(echo)
      defer:
        await muxers.close()
      muxers.clientMuxer.setShortAgent(agent)

      let stream = await muxers.clientMuxer.newStream()
      var data: array[4, byte]
      let reading = stream.readOnce(addr data[0], data.len)
      var closing: Future[void]
      proc closeMuxer(_: pointer) {.gcsafe, raises: [].} =
        # The native read has its data, and `reading` did not resume yet.
        closing = allFutures(stream.reset(), muxers.clientMuxer.close())

      stream.native.toRead.get().doneFut.addCallback(closeMuxer)
      await stream.write("ping")
      check libp2p_peers_identity.metricValue([agent]) == 1

      check (await reading) == 4
      await closing
      check libp2p_peers_identity.metricValue([agent]) == 0
