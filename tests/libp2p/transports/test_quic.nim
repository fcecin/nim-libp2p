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
    muxers/muxer,
    multiaddress,
  ]
import
  ../../tools/[unittest, crypto as cryptoTools, multiaddress, futures, stall_server]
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
    checkUntilTimeout:
      stopFut.finished()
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
    let deadline = sleepAsync(100.milliseconds)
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
