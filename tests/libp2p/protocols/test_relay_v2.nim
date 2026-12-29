# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import
  bearssl, chronos, std/[importutils, sequtils, strutils, tables, times], stew/byteutils
import
  ../../../libp2p/[
    builders,
    switch,
    protocols/connectivity/relay/relay,
    protocols/connectivity/relay/messages,
    protocols/connectivity/relay/utils,
    protocols/connectivity/relay/client,
    protocols/connectivity/relay/rconn,
    signed_envelope,
    peerid,
  ]
import ../../stubs/relaystub
import ../../tools/[unittest, crypto, switch_builder, multiaddress, bufferstream]

proc createSwitch(r: Relay = nil, useYamux: bool = false): Switch =
  var builder = makeStandardSwitchBuilder(TcpWildcardAddress).withCircuitRelay(r)

  if useYamux:
    builder = builder.withYamux()

  return builder.build()

const
  AbcTestCodec = ProtoCodec("/abctest")
  BcaTestCodec = ProtoCodec("/bcatest")
  CabTestCodec = ProtoCodec("/cabtest")

proc createMockRelay(expire: uint64): Switch =
  let mockRelay = createSwitch()
  proc ownAddrs(): seq[MultiAddress] =
    mockRelay.peerInfo.fullAddrs().get()

  mockRelay.mount(HopStub.new(ownAddrs, expire))
  mockRelay

proc tryReserveOnMockRelay(
    cl: RelayClient, expire: uint64
): Future[LPResult[Rsvp]] {.async.} =
  let mockRelay = createMockRelay(expire)
  await mockRelay.start()
  defer:
    await mockRelay.stop()

  # Copy the value out before the deferred await frees the inner future.
  let rsvp = await cl.tryReserve(mockRelay.peerId, mockRelay.peerAddrs)
  rsvp

suite "Circuit Relay V2":
  test "Relay v1 hop is opt-in":
    check:
      Relay.new().codecs == @[RelayV2HopCodec]
      Relay.new(circuitRelayV1 = true).codecs == @[RelayV1Codec]

  test "Relay clamps the reservation TTL to MaxReservationTTL":
    let ttl = MaxReservationTTL + initDuration(hours = 1)
    check:
      Relay.new(reservationTTL = ttl).reservationTTL == MaxReservationTTL
      RelayClient.new(reservationTTL = ttl).reservationTTL == MaxReservationTTL

  suite "RelayConnection":
    asyncTeardown:
      checkTrackers()

    const limit = 10'u64

    proc recordingRelayConn(
        sent: RecordingStream, limitData: uint64 = limit
    ): RelayConnection =
      RelayConnection.new(sent, limitDuration = 0, limitData = limitData)

    asyncTest "writes up to the data limit reach the wrapped stream":
      let sent = RecordingStream.new()
      let conn = recordingRelayConn(sent)
      let msgs = @[newSeq[byte](limit - 1), newSeq[byte](1)]

      for msg in msgs:
        await conn.write(msg)

      check:
        sent.writes == msgs
        not conn.closed()
      await conn.close()
      check not conn.stream.wasResetLocally()

    asyncTest "write past the data limit raises, resets and blocks later writes":
      let sent = RecordingStream.new()
      let conn = recordingRelayConn(sent)

      expect LPStreamLimitError:
        await conn.write(newSeq[byte](limit + 1))

      check:
        len(sent.writes) == 0
        conn.closed()
        conn.stream.wasResetLocally()

      expect LPStreamClosedError:
        await conn.write(newSeq[byte](1))
      check len(sent.writes) == 0

    asyncTest "writes that add up past the data limit raise":
      let sent = RecordingStream.new()
      let conn = recordingRelayConn(sent)
      await conn.write(newSeq[byte](limit))

      expect LPStreamLimitError:
        await conn.write(newSeq[byte](1))

      check:
        len(sent.writes) == 1
        conn.closed()
        conn.stream.wasResetLocally()

    asyncTest "write after close raises LPStreamClosedError and sends nothing":
      let sent = RecordingStream.new()
      let conn = recordingRelayConn(sent)
      await conn.close()

      expect LPStreamClosedError:
        await conn.write(newSeq[byte](1))

      check:
        len(sent.writes) == 0
        conn.dataSent == 0

    asyncTest "duration limit resets the wrapped stream":
      const limitDuration = 1'u32
      let conn = RelayConnection.new(
        TestBufferStream.new(), limitDuration = limitDuration, limitData = 0
      )

      checkUntilTimeout:
        conn.stream.wasResetLocally()
      await conn.close()

    asyncTest "limitData 0 means no limit":
      let sent = RecordingStream.new()
      let conn = recordingRelayConn(sent, limitData = 0)

      await conn.write(newSeq[byte](limit * 100))

      check:
        len(sent.writes) == 1
        not conn.closed()
      await conn.close()

  suite "Voucher":
    test "Reject signed vouchers with missing required fields":
      let
        relayKey = PrivateKey.random()
        relayPeerId = PeerId.init(relayKey).tryGet()
        reservingPeerId = PeerId.init(PrivateKey.random()).tryGet()
        expiration = 123'u64

      let valid = SignedVoucher
        .init(relayKey, Voucher.init(relayPeerId, reservingPeerId, expiration))
        .tryGet()
        .encode()

      let missingRelay = SignedVoucher
        .init(
          relayKey,
          Voucher(
            reservingPeerId: Opt.some(reservingPeerId), expiration: Opt.some(expiration)
          ),
        )
        .tryGet()
        .encode()

      let missingPeer = SignedVoucher
        .init(
          relayKey,
          Voucher(relayPeerId: Opt.some(relayPeerId), expiration: Opt.some(expiration)),
        )
        .tryGet()
        .encode()

      let missingExpiration = SignedVoucher
        .init(
          relayKey,
          Voucher(
            relayPeerId: Opt.some(relayPeerId),
            reservingPeerId: Opt.some(reservingPeerId),
          ),
        )
        .tryGet()
        .encode()

      check:
        SignedVoucher.decode(valid).isOk
        SignedVoucher.decode(missingRelay).error ==
          EnvelopeError.init(EnvelopeFieldMissing, "relayPeerId")
        SignedVoucher.decode(missingPeer).error ==
          EnvelopeError.init(EnvelopeFieldMissing, "reservingPeerId")
        SignedVoucher.decode(missingExpiration).error ==
          EnvelopeError.init(EnvelopeFieldMissing, "expiration")

  suite "Reservation":
    asyncTeardown:
      await allFutures(src1.stop(), src2.stop(), rel.stop())
      checkTrackers()
    var
      ttl {.threadvar.}: int
      ldur {.threadvar.}: uint32
      ldata {.threadvar.}: uint64
      cl1 {.threadvar.}: RelayClient
      cl2 {.threadvar.}: RelayClient
      rv2 {.threadvar.}: Relay
      src1 {.threadvar.}: Switch
      src2 {.threadvar.}: Switch
      rel {.threadvar.}: Switch
      rsvp {.threadvar.}: Rsvp
      range {.threadvar.}: HSlice[times.DateTime, times.DateTime]

    asyncSetup:
      ttl = 3
      ldur = 60
      ldata = 2048
      cl1 = RelayClient.new()
      cl2 = RelayClient.new()
      rv2 = Relay.new(
        reservationTTL = initDuration(seconds = ttl),
        limitDuration = ldur,
        limitData = ldata,
        maxCircuit = 1,
      )
      src1 = createSwitch(cl1)
      src2 = createSwitch(cl2)
      rel = createSwitch(rv2)

      await src1.start()
      await src2.start()
      await rel.start()
      await src1.connect(rel)
      await src2.connect(rel)
      rsvp = await cl1.reserve(rel.peerId, rel.peerAddrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata

    asyncTest "stop drains reservation cleanup and restart creates one fresh loop":
      privateAccess(Relay)
      let previous = rv2.reservationLoop
      check rv2.rsvp.len == 1
      await rv2.stop()
      check:
        previous.finished()
        rv2.rsvp.len == 0
      await rv2.start()
      let current = rv2.reservationLoop
      await rv2.start()
      check:
        current != previous
        not current.finished()
        rv2.reservationLoop == current

    asyncTest "Too many reservations":
      let stream = await cl2.switch.dial(rel, RelayV2HopCodec)
      let pb = encode(HopMessage(msgType: Opt.some(HopMessageType.Reserve)))
      await stream.writeLp(pb)
      let msg = HopMessage.decode(await stream.readLp(RelayMsgSize)).get()
      check:
        msg.msgType == HopMessageType.Status
        msg.status == StatusV2.ReservationRefused

    asyncTest "Holder refreshes its reservation on a full relay":
      privateAccess(Relay)
      let
        holder = src1.peerId
        clockStep = 1.seconds
        before = rv2.rsvp[holder] - clockStep
        count = rv2.rsvp.len()
      # The Windows clock is coarse, so a fast refresh can store the same expiry.
      rv2.rsvp[holder] = before

      let refreshed = await cl1.reserve(rel.peerId, rel.peerAddrs)
      check:
        refreshed.expire.int64.fromUnix.utc in range
        rv2.rsvp[holder] > before
        rv2.rsvp.len() == count

      expect ReservationError:
        discard await cl2.reserve(rel.peerId, rel.peerAddrs)

    asyncTest "tryReserve returns a refused reservation as an error":
      let res = await cl2.tryReserve(rel.peerId, rel.peerAddrs)
      check:
        res.isOfError(ReservationFailedCause)

    # The margin keeps a clock tick from moving an expiry across the limit.
    const
      MaxTtl = MaxReservationTTL.inSeconds()
      Margin = 60'i64

    asyncTest "Reserve fails on an invalid expiry":
      checkpoint "expiry in the past"
      let past = await cl2.tryReserveOnMockRelay((getTime().toUnix() - Margin).uint64)
      check:
        past.isOfError("Bad expiration date")

      checkpoint "expiry above int64.high"
      let tooHigh = await cl2.tryReserveOnMockRelay(int64.high().uint64 + 1)
      check:
        tooHigh.isOfError("Bad expiration date")

    asyncTest "Reserve clamps an expiry beyond MaxReservationTTL":
      checkpoint "expiry just over MaxReservationTTL"
      var before = getTime().toUnix()
      let over =
        (await cl2.tryReserveOnMockRelay((before + MaxTtl + Margin).uint64)).tryGet()
      check:
        over.expire in (before + MaxTtl).uint64 .. (getTime().toUnix() + MaxTtl).uint64

      checkpoint "expiry of int64.high"
      before = getTime().toUnix()
      let high = (await cl2.tryReserveOnMockRelay(int64.high().uint64)).tryGet()
      check:
        high.expire in (before + MaxTtl).uint64 .. (getTime().toUnix() + MaxTtl).uint64

    asyncTest "Reserve keeps an expiry just under MaxReservationTTL":
      let
        expire = (getTime().toUnix() + MaxTtl - Margin).uint64
        rsvp = (await cl2.tryReserveOnMockRelay(expire)).tryGet()
      check:
        rsvp.expire == expire

    asyncTest "Too many reservations + Reconnect":
      expect ReservationError:
        discard await cl2.reserve(rel.peerId, rel.peerAddrs)
      await rel.disconnect(src1)
      rsvp = await cl2.reserve(rel.peerId, rel.peerAddrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata

    asyncTest "Reservation ttl expires":
      await sleepAsync(chronos.timer.seconds(ttl + 1))
      rsvp = await cl1.reserve(rel.peerId, rel.peerAddrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata

    asyncTest "Connect to a circuit address without a destination peer id fails":
      let circuit = MultiAddress
        .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
        .get()

      expect DialFailedError:
        discard await src1.connect(circuit, allowUnknownPeerId = true)

    asyncTest "Reservation over relay":
      let
        rv2add = Relay.new()
        addrs = @[
          MultiAddress
            .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
            .get()
        ]
      rv2add.setup(src2)
      await rv2add.start()
      src2.mount(rv2add)
      rv2.maxCircuit.inc()

      rsvp = await cl2.reserve(rel.peerId, rel.peerAddrs)
      range = now().utc + (ttl - 3).seconds .. now().utc + (ttl + 3).seconds
      check:
        rsvp.expire.int64.fromUnix.utc in range
        rsvp.limitDuration == ldur
        rsvp.limitData == ldata
      expect ReservationError:
        discard await cl1.reserve(src2.peerId, addrs)

  suite "Reservation addresses":
    asyncTeardown:
      checkTrackers()

    const
      PublicAddrs = [
        "/ip4/8.8.8.8/tcp/4001", "/ip4/8.8.8.8/udp/4001/quic-v1",
        "/ip6/2606:4700:4700::1111/tcp/4001/ws", "/dns4/relay.example.org/tcp/443/wss",
      ]
      PrivateAddrs = [
        "/ip4/127.0.0.1/tcp/4001", "/ip4/10.0.0.7/udp/4001/quic-v1",
        "/ip4/192.168.1.5/tcp/4001", "/ip4/169.254.1.1/tcp/4001", "/ip6/::1/tcp/4001",
        "/ip6/fe80::1/tcp/4001", "/ip6/fd00::1/tcp/4001",
        "/ip6/::ffff:192.168.1.5/tcp/4001",
      ]

    proc addrsOf(relay: PeerId, addrs: openArray[string]): seq[MultiAddress] =
      ## `addrs` in the form that `Relay` gives them in a reservation.
      addrs.mapIt(ma(it & "/p2p/" & $relay))

    proc unusableAddrsOf(relay: PeerId): seq[MultiAddress] =
      let
        address = "/ip4/8.8.8.8/tcp/4001"
        relayPart = "/p2p/" & $relay
        otherPart = "/p2p/" & $PeerId.random()
      @[
        ma(address), # no peer ID
        ma(address & otherPart), # the peer ID of a different peer
        ma(address & otherPart & relayPart), # two different peer IDs
        ma(address & relayPart & "/p2p-circuit"), # a circuit over the relay
        ma(address & otherPart & "/p2p-circuit" & relayPart), # a circuit to the relay
        ma(address & "/p2p-circuit" & relayPart), # a circuit over an unknown relay
        ma(address & relayPart & "/ws"), # a transport after the peer ID
        ma(relayPart), # no network address
      ]

    test "filterReservationAddrs keeps only direct addresses of the relay":
      let
        relay = PeerId.random()
        direct = relay.addrsOf(PrivateAddrs) & relay.addrsOf(PublicAddrs)
        unusable = relay.unusableAddrsOf()

      for address in unusable:
        checkpoint $address
        check filterReservationAddrs([address], relay).len == 0
      check filterReservationAddrs(unusable & direct, relay) == direct

    test "filterReservationAddrs keeps only public addresses of a public relay":
      let
        relay = PeerId.random()
        public = relay.addrsOf(PublicAddrs)
        private = relay.addrsOf(PrivateAddrs)

      check filterReservationAddrs(private & public, relay, publicRelayOnly = true) ==
        public

    test "filterReservationAddrs rejects an address that is not a usable transport":
      let
        relay = PeerId.random()
        relayPart = ma("/p2p/" & $relay)
        networks = [
          "/dns4/a",
          "/dns4/a/tcp/0",
          "/dns4/a/udp/4001",
          "/dns4/a/udp/0/quic-v1",
          "/dns4/a/ipfs/" & $PeerId.random(),
          "/dns4/a/tcp/4001/ipfs/" & $PeerId.random(),
          "/dnsaddr/a",
          "/dnsaddr/a/tcp/4001",
          "/ip4/1.2.3.4/tcp/0",
          "/ip4/1.2.3.4/udp/4001",
          "/ip4/1.2.3.4/tcp/4001/tcp/0",
          "/ip4/1.2.3.4/tcp/4001/p2p/" & $relay,
          "/ip4/0.0.0.0/tcp/4001",
          "/ip6/::/tcp/4001",
          "/ip6/::ffff:0.0.0.0/tcp/4001",
          "/unix/foo",
          "/memorytransport/foo",
        ]
      for network in networks:
        checkpoint network
        # In text, a path such as `/unix/x` includes all the parts after it.
        let address = ma(network).concat(relayPart).tryGet()
        for publicRelayOnly in [false, true]:
          check filterReservationAddrs([address], relay, publicRelayOnly).len == 0

    test "filterReservationAddrs rejects a non-global IP address of a public relay":
      let relay = PeerId.random()
      for ip in [
        "/ip4/224.0.0.1", "/ip4/240.0.0.1", "/ip6/ff02::1", "/ip6/fec0::1",
        "/ip6/2002:808:808::1", "/ip6/64:ff9b::808:808", "/ip6/::808:808",
        "/ip6/::ffff:10.0.0.1",
      ]:
        checkpoint ip
        let addrs = relay.addrsOf([ip & "/tcp/4001"])
        check filterReservationAddrs(addrs, relay, publicRelayOnly = true).len == 0

    test "filterReservationAddrs rejects an address with no space for the circuit part":
      let
        relay = PeerId.random()
        circuitPart = ma("/p2p-circuit")
      proc withName(length: int): MaResult[MultiAddress] =
        MultiAddress.init("/dns4/" & repeat('a', length) & "/tcp/4001/p2p/" & $relay)

      # Find the longest name that gives a valid address.
      var length = 1
      while withName(length + 1).isOk():
        inc length
      let
        longest = withName(length).tryGet()
        shorter = withName(length - 8).tryGet()
      check:
        longest.concat(circuitPart).isErr()
        filterReservationAddrs([longest, shorter], relay) == @[shorter]

    test "filterReservationAddrs removes duplicates and limits the number of addresses":
      let
        relay = PeerId.random()
        ports = toSeq(1 .. MaxReservationAddrs + 4)
        unique = relay.addrsOf(ports.mapIt("/ip4/8.8.8.8/tcp/" & $it))
      check:
        filterReservationAddrs(unique[0 .. 1] & unique[0 .. 2], relay) == unique[0 .. 2]
        filterReservationAddrs(unique & unique, relay) ==
          unique[0 ..< MaxReservationAddrs]
        # Duplicates and unusable addresses do not count toward the limit.
        filterReservationAddrs(
          newSeqWith(MaxReservationAddrs, unique[0]) & relay.unusableAddrsOf() & unique,
          relay,
        ) == unique[0 ..< MaxReservationAddrs]

    asyncTest "Reserve keeps private addresses of a relay with a private IP address":
      let
        cl = RelayClient.new()
        src = createSwitch(cl)
        rel = createSwitch()
        direct = rel.peerId.addrsOf(PrivateAddrs) & rel.peerId.addrsOf(PublicAddrs)
        answer = rel.peerId.unusableAddrsOf() & direct
      rel.mount(
        HopStub.new(
          proc(): seq[MultiAddress] =
            answer
        )
      )
      await allFutures(src.start(), rel.start())
      defer:
        await allFutures(src.stop(), rel.stop())

      let rsvp = await cl.reserve(rel.peerId, rel.peerAddrs)
      check rsvp.addrs == direct

    asyncTest "Reserve keeps only public addresses of a relay with a public IP address":
      let
        cl = RelayClient.new()
        src = createSwitch(cl)
        rel = createSwitch()
        public = rel.peerId.addrsOf(PublicAddrs)
        private = rel.peerId.addrsOf(PrivateAddrs)
      var answer: seq[MultiAddress]
      rel.mount(
        HopStub.new(
          proc(): seq[MultiAddress] =
            answer
        )
      )
      await allFutures(src.start(), rel.start())
      defer:
        await allFutures(src.stop(), rel.stop())

      await src.connect(rel)
      # A new stream gets its observed address from the connection.
      let conn = src.connManager.selectMuxer(rel.peerId).connection
      for remote in ["/ip4/8.8.8.8/tcp/4001", "/ip6/::ffff:8.8.8.8/tcp/4001"]:
        checkpoint remote
        conn.observedAddr = Opt.some(ma(remote))
        answer = private & public
        let rsvp = await cl.reserve(rel.peerId)
        check rsvp.addrs == public

        answer = private
        let refused = await cl.tryReserve(rel.peerId)
        check refused.isOfError(ReservationFailedCause)

      # Tor gives no observed address.
      for remote in [Opt.some(ma("/ip4/192.168.1.5/tcp/4001")), Opt.none(MultiAddress)]:
        checkpoint $remote
        conn.observedAddr = remote
        let rsvp = await cl.reserve(rel.peerId)
        check rsvp.addrs == private

    asyncTest "tryReserve returns a reservation without a usable address as an error":
      let
        cl = RelayClient.new()
        src = createSwitch(cl)
        rel = createSwitch()
      var answer: seq[MultiAddress]
      rel.mount(
        HopStub.new(
          proc(): seq[MultiAddress] =
            answer
        )
      )
      await allFutures(src.start(), rel.start())
      defer:
        await allFutures(src.stop(), rel.stop())

      for addrs in [newSeq[MultiAddress](), rel.peerId.unusableAddrsOf()]:
        checkpoint $addrs.len & " addresses"
        answer = addrs
        let res = await cl.tryReserve(rel.peerId, rel.peerAddrs)
        check res.isOfError(ReservationFailedCause)

  for (useYamux, muxName) in [(false, "Mplex"), (true, "Yamux")]:
    let (useYamux, muxName) = (useYamux, muxName) # capture loop vars for the closures
    suite "Circuit Relay V2 Connection using " & muxName:
      asyncTeardown:
        checkTrackers()
      var
        customProtoCodec {.threadvar.}: ProtoCodec
        proto {.threadvar.}: LPProtocol
        ttl {.threadvar.}: int
        ldur {.threadvar.}: uint32
        ldata {.threadvar.}: uint64
        srcCl {.threadvar.}: RelayClient
        dstCl {.threadvar.}: RelayClient
        rv2 {.threadvar.}: Relay
        src {.threadvar.}: Switch
        dst {.threadvar.}: Switch
        rel {.threadvar.}: Switch
        rsvp {.threadvar.}: Rsvp
        stream {.threadvar.}: Stream

      asyncSetup:
        customProtoCodec = ProtoCodec("/test")
        proto = new LPProtocol
        proto.codec = customProtoCodec
        ttl = 60
        ldur = 120
        ldata = 16384
        srcCl = RelayClient.new()
        dstCl = RelayClient.new()
        src = createSwitch(srcCl, useYamux)
        dst = createSwitch(dstCl, useYamux)
        rel = createSwitch(nil, useYamux)

      asyncTest "Connection succeed":
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "test1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test2")
            check:
              "test3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerId, rel.peerAddrs)

        stream = await src.dial(dst.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("test1")
        check:
          "test2" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("test3")
        check:
          "test4" == string.fromBytes(await stream.readLp(1024))
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Connection duration exceeded":
        ldur = 3
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check "wanna sleep?" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("yeah!")
            check "go!" == string.fromBytes(await stream.readLp(1024))
          except LPStreamError:
            raiseAssert "Unexpected LPStreamError when writing"

          await sleepAsync(chronos.timer.seconds(ldur + 1))

          expect LPStreamError:
            await stream.writeLp("that was a cool power nap")
          await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerId, rel.peerAddrs)
        stream = await src.dial(dst.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("wanna sleep?")
        check:
          "yeah!" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("go!")
        expect LPStreamEOFError:
          discard await stream.readLp(1024)
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Connection data exceeded":
        ldata = 1000
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check "count me the better story you know" ==
              string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("do you expect a lorem ipsum or...?")
            check "surprise me!" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp(
              """Call me Ishmael. Some years ago--never mind how long
    precisely--having little or no money in my purse, and nothing
    particular to interest me on shore, I thought I would sail about a
    little and see the watery part of the world. It is a way I have of
    driving off the spleen and regulating the circulation. Whenever I
    find myself growing grim about the mouth; whenever it is a damp,
    drizzly November in my soul; whenever I find myself involuntarily
    pausing before coffin warehouses, and bringing up the rear of every
    funeral I meet; and especially whenever my hypos get such an upper
    hand of me, that it requires a strong moral principle to prevent me
    from deliberately stepping into the street, and methodically knocking
    people's hats off--then, I account it high time to get to sea as soon
    as I can. This is my substitute for pistol and ball. With a
    philosophical flourish Cato throws himself upon his sword; I quietly
    take to the ship."""
            )
          except LPStreamError:
            discard # will get here after data exceeded
          finally:
            await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerId, rel.peerAddrs)
        stream = await src.dial(dst.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("count me the better story you know")
        check:
          "do you expect a lorem ipsum or...?" ==
            string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("surprise me!")
        expect LPStreamEOFError:
          discard await stream.readLp(1024)
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Reservation ttl expire during connection":
        ttl = 3
        proto.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "test1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test2")
            check:
              "test3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("test4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        rv2 = Relay.new(
          reservationTTL = initDuration(seconds = ttl),
          limitDuration = ldur,
          limitData = ldata,
        )
        rv2.setup(rel)
        rel.mount(rv2)
        dst.mount(proto)

        await rel.start()
        await src.start()
        await dst.start()

        let addrs = MultiAddress
          .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
          .get()

        await src.connect(rel)
        await dst.connect(rel)

        rsvp = await dstCl.reserve(rel.peerId, rel.peerAddrs)
        stream = await src.dial(dst.peerId, @[addrs], customProtoCodec)
        await stream.writeLp("test1")
        check:
          "test2" == string.fromBytes(await stream.readLp(1024))
        await stream.writeLp("test3")
        check:
          "test4" == string.fromBytes(await stream.readLp(1024))
        await src.disconnect(rel)
        await sleepAsync(chronos.timer.seconds(ttl + 1))

        expect DialFailedError:
          await stream.close()
          await src.connect(rel)
          stream = await src.dial(dst.peerId, @[addrs], customProtoCodec)
        await allFutures(stream.close())
        await allFutures(src.stop(), dst.stop(), rel.stop())

      asyncTest "Connection over relay":
        let
          rel2Cl = RelayClient.new(canHop = true)
          rel2 = createSwitch(rel2Cl, useYamux)
          rv2 = Relay.new()
        rv2.setup(rel)
        rel.mount(rv2)
        await rel.start()
        await rel2.start()
        await src.start()
        await dst.start()
        defer:
          await allFutures(src.stop(), dst.stop(), rel.stop(), rel2.stop())

        await src.connect(rel)
        await rel2.connect(rel)
        await dst.connect(rel2)
        discard await rel2Cl.reserve(rel.peerId, rel.peerAddrs)
        discard await dstCl.reserve(rel2.peerId, rel2.peerAddrs)

        # Reach rel2 through rel, then request a second hop to dst.
        let relayAddr = MultiAddress
          .init($rel.peerAddrs[0] & "/p2p/" & $rel.peerId & "/p2p-circuit")
          .get()
        let hop = await src.dial(rel2.peerId, @[relayAddr], RelayV2HopCodec)
        defer:
          await hop.close()
        await hop.writeLp(
          encode(
            HopMessage(
              msgType: Opt.some(HopMessageType.Connect),
              peer: Opt.some(Peer(peerId: Opt.some(dst.peerId))),
            )
          )
        )
        let reply = HopMessage.decode(await hop.readLp(RelayMsgSize)).get()
        check:
          reply.msgType == HopMessageType.Status
          reply.status == StatusV2.PermissionDenied

      asyncTest "Connection using ClientRelay":
        var
          protoABC = new LPProtocol
          protoBCA = new LPProtocol
          protoCAB = new LPProtocol
        protoABC.codec = AbcTestCodec
        protoABC.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "testABC1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testABC2")
            check:
              "testABC3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testABC4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        protoBCA.codec = BcaTestCodec
        protoBCA.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "testBCA1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testBCA2")
            check:
              "testBCA3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testBCA4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()
        protoCAB.codec = CabTestCodec
        protoCAB.handler = proc(
            stream: Stream, proto: ProtoCodec
        ) {.async: (raises: [CancelledError]).} =
          try:
            check:
              "testCAB1" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testCAB2")
            check:
              "testCAB3" == string.fromBytes(await stream.readLp(1024))
            await stream.writeLp("testCAB4")
          except LPStreamError:
            raiseAssert "LPStreamError while handling connection"
          finally:
            await stream.close()

        let
          clientA = RelayClient.new(canHop = true)
          clientB = RelayClient.new(canHop = true)
          clientC = RelayClient.new(canHop = true)
          switchA = createSwitch(clientA, useYamux)
          switchB = createSwitch(clientB, useYamux)
          switchC = createSwitch(clientC, useYamux)

        switchA.mount(protoBCA)
        switchB.mount(protoCAB)
        switchC.mount(protoABC)

        await switchA.start()
        await switchB.start()
        await switchC.start()

        let
          addrsABC = MultiAddress
            .init($switchB.peerAddrs[0] & "/p2p/" & $switchB.peerId & "/p2p-circuit")
            .get()
          addrsBCA = MultiAddress
            .init($switchC.peerAddrs[0] & "/p2p/" & $switchC.peerId & "/p2p-circuit")
            .get()
          addrsCAB = MultiAddress
            .init($switchA.peerAddrs[0] & "/p2p/" & $switchA.peerId & "/p2p-circuit")
            .get()

        await switchA.connect(switchB)
        await switchB.connect(switchC)
        await switchC.connect(switchA)
        discard await clientA.reserve(switchC.peerId, switchC.peerAddrs)
        discard await clientB.reserve(switchA.peerId, switchA.peerAddrs)
        discard await clientC.reserve(switchB.peerId, switchB.peerAddrs)
        let connABC = await switchA.dial(switchC.peerId, @[addrsABC], AbcTestCodec)
        let connBCA = await switchB.dial(switchA.peerId, @[addrsBCA], BcaTestCodec)
        let connCAB = await switchC.dial(switchB.peerId, @[addrsCAB], CabTestCodec)

        await connABC.writeLp("testABC1")
        await connBCA.writeLp("testBCA1")
        await connCAB.writeLp("testCAB1")
        check:
          "testABC2" == string.fromBytes(await connABC.readLp(1024))
          "testBCA2" == string.fromBytes(await connBCA.readLp(1024))
          "testCAB2" == string.fromBytes(await connCAB.readLp(1024))
        await connABC.writeLp("testABC3")
        await connBCA.writeLp("testBCA3")
        await connCAB.writeLp("testCAB3")
        check:
          "testABC4" == string.fromBytes(await connABC.readLp(1024))
          "testBCA4" == string.fromBytes(await connBCA.readLp(1024))
          "testCAB4" == string.fromBytes(await connCAB.readLp(1024))
        await allFutures(connABC.close(), connBCA.close(), connCAB.close())
        await allFutures(switchA.stop(), switchB.stop(), switchC.stop())
