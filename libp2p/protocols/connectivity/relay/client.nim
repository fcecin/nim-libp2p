# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import sequtils, times
import chronos, chronicles
import
  ./relay,
  ./messages,
  ./rconn,
  ./utils,
  ../../../peerinfo,
  ../../../switch,
  ../../../multiaddress,
  ../../../multicodec,
  ../../../stream/connection,
  ../../../signed_envelope,
  ../../../utils/ipaddr,
  ../../../wire

logScope:
  topics = "libp2p relay"

const
  RelayClientMsgSize = 4096
  RelayInvalidVoucherCause = "Invalid voucher"
  RelayWriteStopStatusCause = "error writing stop status"
  RelayUnexpectedResponseCause = "Unexpected relay response type"
  RelayMissingReservationCause = "Missing reservation information"
  RelayMissingExpireCause = "Missing expire"
  RelayBadExpirationCause = "Bad expiration date"
  RelayMissingVoucherPeerIdCause = "Missing voucher relay PeerId"
  RelayVoucherPeerIdMismatchCause = "Voucher relay PeerId mismatch"
  RelayDialPeerFailedCause* = "dial relay peer failed"
    ## Error cause of a relayed dial that cannot reach the relay peer.
  RelayInvalidReservationCause = "Invalid reservation response"
  RelayHopOpenStreamCause = "Hop can't open destination stream"
  RelayHopWrongMsgTypeCause = "Hop can't open destination stream: wrong message type"
  RelayHopStatusFailedCause = "Hop can't open destination stream: status failed"
  RelayWriteHopRequestCause = "error writing hop request"
  RelayReadStopResponseCause = "error reading stop response"
  RelayUnexpectedStopResponseCause = "Unexpected stop response"
  RelayStopFailureCause = "Relay stop failure"
  RelayInvalidStopResponseCause = "invalid stop response"
  RelayExchangeStopCause = "error exchanging stop messages"
  RelayReadStopMessageCause = "error reading stop message"
  RelayReadMessageCause = "error reading relay message"
  RelayUnexpectedProtocolCause = "unexpected protocol"
  StopRejectCloseTimeout* = chronos.seconds(1)
    ## Maximum wait for the EOF of the relay after the client rejects a STOP request.
  MaxStopRejectDrainBytes = 4096
    ## Maximum unread bytes drained from a rejected STOP stream before resetting it.

type
  RelayClientError* = object of LPError
  ReservationError* = object of RelayClientError
  RelayDialError* = object of DialFailedError
  RelayV1DialError* = object of RelayDialError
  RelayV2DialError* = object of RelayDialError
  RelayClientAddConn* = proc(
    conn: RawConn, duration: uint32, data: uint64
  ): Future[void] {.gcsafe, async: (raises: [CancelledError]).}
  RelayStopAllowed* = proc(peerId: PeerId): bool {.gcsafe, raises: [].}
    ## Returns true when the client accepts a STOP request from the relay `peerId`.
    ## The client calls it one time for each request.
  RelayClient* = ref object of Relay
    onNewConnection*: RelayClientAddConn
    allowStop*: RelayStopAllowed ## `nil` accepts all relays.
    canHop: bool

  Rsvp* = object
    expire*: uint64 # required, Unix expiration time (UTC)
    addrs*: seq[MultiAddress] # direct addresses of the relay, with its peer ID
    voucher*: Opt[Voucher] # optional, reservation voucher
    limitDuration*: uint32 # seconds
    limitData*: uint64 # bytes

proc sendStopError(
    stream: Stream, code: StatusV2
) {.async: (raises: [CancelledError]).} =
  trace "send stop status", status = $code & " (" & $ord(code) & ")"
  try:
    let msg =
      StopMessage(msgType: Opt.some(StopMessageType.Status), status: Opt.some(code))
    await stream.writeLp(encode(msg))
  except CancelledError as e:
    raise e
  except LPStreamError as e:
    trace "failed to send stop status", err = e.msg

proc discardUntilEof(stream: Stream) {.async: (raises: [CancelledError]).} =
  var
    buf: array[256, byte]
    drained = 0
  try:
    while drained < MaxStopRejectDrainBytes:
      let n = await stream.readOnce(addr buf[0], buf.len)
      if n == 0:
        return
      drained.inc(n)
  except LPStreamError as e:
    trace "rejected STOP stream ended", err = e.msg

proc endRejectedStop(stream: Stream) {.async: (raises: [CancelledError]).} =
  ## Closes the write side, then resets `stream` if the relay does not close in time.
  # The request can be unread here, and `retire` resets a stream with unread bytes.
  # On mplex, that reset can remove the status before the relay reads it.
  await stream.closeWrite()
  let drainFut = stream.discardUntilEof()
  var ended = false
  try:
    ended = await drainFut.withTimeout(StopRejectCloseTimeout)
  finally:
    if not drainFut.finished():
      await noCancel drainFut.cancelAndWait()
    if not ended or not stream.atEof():
      await noCancel stream.reset()

proc rejectStop(stream: Stream, code: StatusV2) {.async: (raises: [CancelledError]).} =
  await sendStopError(stream, code)
  await endRejectedStop(stream)

proc rejectStop(stream: Stream, code: StatusV1) {.async: (raises: [CancelledError]).} =
  await sendStatus(stream, code)
  await endRejectedStop(stream)

proc isStopAllowed(cl: RelayClient, relayPeerId: PeerId): bool =
  cl.allowStop.isNil() or cl.allowStop(relayPeerId)

proc handleRelayedConnect(
    cl: RelayClient, stream: Stream, msg: StopMessage
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  let
    # TODO iftech/nim-libp2p#3615 check the go version to see in which way this could fail
    # it's unclear in the spec
    srcPeer = msg.peer.valueOr:
      await rejectStop(stream, StatusV2.MalformedMessage)
      return ok()
    src = srcPeer.peerId.valueOr:
      await rejectStop(stream, StatusV2.MalformedMessage)
      return ok()
    limitDuration = msg.limit.get(Limit()).duration
    limitData = msg.limit.get(Limit()).data
    msg = StopMessage(msgType: Opt.some(StopMessageType.Status), status: Opt.some(Ok))

  trace "incoming relay connection", src

  if cl.onNewConnection.isNil():
    await rejectStop(stream, StatusV2.ConnectionFailed)
    return ok()

  try:
    await stream.writeLp(encode(msg))
  except LPStreamError as e:
    return err(e, RelayWriteStopStatusCause)

  # This sound redundant but the callback could, in theory, be set to nil during
  # stream.writeLp so it's safer to double check
  if cl.onNewConnection.isNil():
    await stream.close()
  else:
    await cl.onNewConnection(stream, limitDuration, limitData)
  ok()

const ReservationFailedCause* = "Reservation failed"

const
  MaxReservationAddrs* = 16
    ## Maximum number of relay addresses that one reservation can give.
    ## Without this limit, one relay can fill the address list that Identify sends.
  RelayedPathCodecs = [multiCodec("p2p"), multiCodec("ipfs"), multiCodec("p2p-circuit")]
  WireTransport = mapOr(TCP, WebSockets, QUIC_V1)

proc networkAddr(address: MultiAddress, relayPeerId: PeerId): Opt[MultiAddress] =
  ## The part of `address` before `/p2p/<relayPeerId>`.
  ## None if `address` has no network part, has a circuit or a different peer ID,
  ## or does not end with exactly one relay peer ID.
  let relayPart = MultiAddress.init(multiCodec("p2p"), relayPeerId).valueOr:
    return Opt.none(MultiAddress)
  var
    network: MultiAddress
    hasRelayPart = false
  for item in address:
    let
      part = item.valueOr:
        return Opt.none(MultiAddress)
      codec = part.protoCode().valueOr:
        return Opt.none(MultiAddress)
    if not hasRelayPart and part == relayPart:
      hasRelayPart = true
    elif hasRelayPart or codec in RelayedPathCodecs:
      return Opt.none(MultiAddress)
    else:
      network.append(part).isOkOr:
        return Opt.none(MultiAddress)
  if not hasRelayPart or network.isEmpty():
    return Opt.none(MultiAddress)
  Opt.some(network)

proc hasZeroPort(network: MultiAddress): bool =
  ## True if a TCP or UDP part of `network` has port 0.
  ## `isDialableMA` examines only the first port.
  for item in network:
    let part = item.valueOr:
      return true
    for codec in [TcpMultiCodec, UdpMultiCodec]:
      part.getProtocolArgument(codec).ifValue(port):
        if port.allIt(it == 0):
          return true
  false

proc isDialableTransport(network: MultiAddress): bool =
  ## True for TCP, WebSocket or QUIC v1 on a specified host and a port that is not 0.
  ## A `/dnsaddr` name is not a host, because it can resolve to any address.
  WireTransport.match(network) and not DNSADDR.matchPartial(network) and
    network.isDialableMA() and not network.hasZeroPort()

proc filterReservationAddrs*(
    addrs: openArray[MultiAddress], relayPeerId: PeerId, publicRelayOnly: bool = false
): seq[MultiAddress] =
  ## Keeps the addresses that go directly to `relayPeerId` and have its peer ID.
  ## The result has no duplicates and a maximum of `MaxReservationAddrs` addresses.
  ## With `publicRelayOnly`, it keeps only public IP addresses and DNS names.
  ## Without this limit, a public relay can send peers to hosts in their own networks.
  let circuitPart = MultiAddress.init(multiCodec("p2p-circuit")).valueOr:
    return @[]

  proc isUsable(address: MultiAddress): bool =
    let network = address.networkAddr(relayPeerId).valueOr:
      return false
    # An address near the size limit has no space for the circuit part.
    network.isDialableTransport() and (not publicRelayOnly or network.isPublicMA()) and
      address.concat(circuitPart).isOk()

  var accepted: seq[MultiAddress]
  for address in addrs:
    if accepted.len == MaxReservationAddrs:
      break
    if address notin accepted and address.isUsable():
      accepted.add(address)
  accepted

proc hasPublicRemote(stream: Stream): bool =
  ## True if the remote peer of `stream` has a public IP address.
  let
    remoteAddr = stream.observedAddr.valueOr:
      return false
    remoteIp = remoteAddr.getIp().valueOr:
      return false
  remoteIp.isGlobalIP()

proc toRsvp(
    msg: HopMessage, relayPeerId: PeerId, publicRelayOnly: bool = false
): LPResult[Rsvp] =
  if msg.msgType != HopMessageType.Status:
    return err(RelayUnexpectedResponseCause)
  if msg.status != Ok:
    return err(ReservationFailedCause)

  let reservation = msg.reservation.valueOr:
    return err(RelayMissingReservationCause)
  let expire = reservation.expire.valueOr:
    return err(RelayMissingExpireCause)
  let now = getTime().toUnix()
  if expire > int64.high().uint64 or expire < now.uint64:
    return err(RelayBadExpirationCause)

  let maxExpire = (now + MaxReservationTTL.inSeconds()).uint64
  if expire > maxExpire:
    debug "Clamping relay reservation expiry", relayPeerId, expire, maxExpire

  let addrs = reservation.addrs.filterReservationAddrs(relayPeerId, publicRelayOnly)
  if addrs.len < reservation.addrs.len:
    debug "Dropped addresses of a relay reservation",
      relayPeerId,
      dropped = reservation.addrs.len - addrs.len,
      accepted = addrs.len,
      publicRelayOnly
  if addrs.len == 0:
    return err("no usable relay address", ReservationFailedCause)

  var rsvp = Rsvp(
    expire: min(expire, maxExpire),
    addrs: addrs,
    limitDuration: msg.limit.get(Limit()).duration,
    limitData: msg.limit.get(Limit()).data,
  )
  reservation.svoucher.ifValue(sv):
    let svoucher = SignedVoucher.decode(sv).valueOr:
      return err($error, RelayInvalidVoucherCause)
    let voucherRelayPeerId = svoucher.data.relayPeerId.valueOr:
      return err(RelayMissingVoucherPeerIdCause)
    if voucherRelayPeerId != relayPeerId:
      return err(RelayVoucherPeerIdMismatchCause)
    rsvp.voucher = Opt.some(svoucher.data)

  ok(rsvp)

proc tryReserve*(
    cl: RelayClient, peerId: PeerId, addrs: seq[MultiAddress] = @[]
): Future[LPResult[Rsvp]] {.async: (raises: [CancelledError]).} =
  let stream =
    try:
      await cl.switch.dial(peerId, addrs, RelayV2HopCodec)
    except DialFailedError as e:
      return err(e, RelayDialPeerFailedCause)
  defer:
    await stream.close()

  let msg =
    try:
      await stream.writeLp(
        encode(HopMessage(msgType: Opt.some(HopMessageType.Reserve)))
      )
      HopMessage.decode(await stream.readLp(RelayClientMsgSize)).valueOr:
        return err(error, RelayInvalidReservationCause)
    except LPStreamError as e:
      trace "error writing or reading reservation message", err = e.msg
      return err(e)

  msg.toRsvp(peerId, publicRelayOnly = stream.hasPublicRemote())

proc reserve*(
    cl: RelayClient, peerId: PeerId, addrs: seq[MultiAddress] = @[]
): Future[Rsvp] {.async: (raises: [ReservationError, CancelledError]).} =
  (await cl.tryReserve(peerId, addrs)).valueOrRaise(ReservationError)

func checkHopResponse(msg: Result[RelayMessage, string]): LPResult[void] =
  let response = msg.valueOr:
    return err(error, RelayHopOpenStreamCause)
  if response.msgType != RelayType.Status:
    return err(RelayHopWrongMsgTypeCause)
  if response.status != StatusV1.Success:
    return err(RelayHopStatusFailedCause)
  ok()

proc tryDialPeerV1*(
    cl: RelayClient, stream: Stream, dstPeerId: PeerId, dstAddrs: seq[MultiAddress]
): Future[LPResult[RawConn]] {.async: (raises: [CancelledError]).} =
  let msg = RelayMessage(
    msgType: Opt.some(RelayType.Hop),
    srcPeer: Opt.some(
      RelayPeer(peerId: cl.switch.peerInfo.peerId, addrs: cl.switch.peerInfo.addrs)
    ),
    dstPeer: Opt.some(RelayPeer(peerId: dstPeerId, addrs: dstAddrs)),
  )

  trace "Dial peer", msgSend = msg

  try:
    await stream.writeLp(encode(msg))
  except LPStreamError as e:
    trace "error writing hop request", err = e.msg
    return err(e, RelayWriteHopRequestCause)

  let response =
    try:
      RelayMessage.decode(await stream.readLp(RelayClientMsgSize))
    except LPStreamError as e:
      trace "error reading stop response", err = e.msg
      await sendStatus(stream, StatusV1.HopCantOpenDstStream)
      return err(e, RelayReadStopResponseCause)

  checkHopResponse(response).isOkOr:
    await sendStatus(stream, StatusV1.HopCantOpenDstStream)
    return err(error)

  ok(stream)

proc dialPeerV1*(
    cl: RelayClient, stream: Stream, dstPeerId: PeerId, dstAddrs: seq[MultiAddress]
): Future[RawConn] {.async: (raises: [CancelledError, RelayV1DialError]).} =
  (await cl.tryDialPeerV1(stream, dstPeerId, dstAddrs)).valueOrRaise(RelayV1DialError)

func checkStopResponse(msg: HopMessage): LPResult[void] =
  if msg.msgType != HopMessageType.Status:
    return err(RelayUnexpectedStopResponseCause)
  if msg.status != Ok:
    return err(RelayStopFailureCause)
  ok()

proc tryDialPeerV2*(
    cl: RelayClient,
    relayConn: RelayConnection,
    dstPeerId: PeerId,
    dstAddrs: seq[MultiAddress],
): Future[LPResult[RawConn]] {.async: (raises: [CancelledError]).} =
  let p = Peer(peerId: Opt.some(dstPeerId), addrs: dstAddrs)

  trace "Dial peer", peer = p

  let response =
    try:
      await relayConn.writeLp(
        encode(HopMessage(msgType: Opt.some(HopMessageType.Connect), peer: Opt.some(p)))
      )
      HopMessage.decode(await relayConn.readLp(RelayClientMsgSize)).valueOr:
        return err(error, RelayInvalidStopResponseCause)
    except LPStreamError as e:
      trace "error exchanging stop messages", err = e.msg
      return err(e, RelayExchangeStopCause)

  checkStopResponse(response).isOkOr:
    trace "Relay stop failed", description = response.status
    return err(error)

  relayConn.limitDuration = response.limit.get(Limit()).duration
  relayConn.limitData = response.limit.get(Limit()).data
  ok(RawConn(relayConn))

proc dialPeerV2*(
    cl: RelayClient,
    relayConn: RelayConnection,
    dstPeerId: PeerId,
    dstAddrs: seq[MultiAddress],
): Future[RawConn] {.async: (raises: [RelayV2DialError, CancelledError]).} =
  (await cl.tryDialPeerV2(relayConn, dstPeerId, dstAddrs)).valueOrRaise(
    RelayV2DialError
  )

proc handleStopStreamV2(
    cl: RelayClient, stream: Stream
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  # Reject before the client reads the request, so it parses no data from this relay.
  if not cl.isStopAllowed(stream.peerId):
    trace "STOP request rejected, relay not allowed", relayPeerId = stream.peerId
    await rejectStop(stream, StatusV2.PermissionDenied)
    return ok()

  let decoded =
    try:
      StopMessage.decode(await stream.readLp(RelayClientMsgSize))
    except LPStreamError as e:
      return err(e, RelayReadStopMessageCause)
  let msg = decoded.valueOr:
    await rejectStop(stream, StatusV2.MalformedMessage)
    return ok()
  trace "client circuit relay v2 handle stream", msg

  if msg.msgType != StopMessageType.Connect:
    trace "Unexpected client / relayv2 handshake", msgType = msg.msgType
    await rejectStop(stream, StatusV2.MalformedMessage)
    return ok()

  await cl.handleRelayedConnect(stream, msg)

proc handleStop(
    cl: RelayClient, stream: Stream, msg: RelayMessage
) {.async: (raises: [CancelledError]).} =
  if not cl.isStopAllowed(stream.peerId):
    trace "STOP request rejected, relay not allowed", relayPeerId = stream.peerId
    await rejectStop(stream, StatusV1.StopRelayRefused)
    return

  let src = msg.srcPeer.valueOr:
    await rejectStop(stream, StatusV1.StopSrcMultiaddrInvalid)
    return

  let dst = msg.dstPeer.valueOr:
    await rejectStop(stream, StatusV1.StopDstMultiaddrInvalid)
    return

  if dst.peerId != cl.switch.peerInfo.peerId:
    await rejectStop(stream, StatusV1.StopDstMultiaddrInvalid)
    return

  trace "get a relay connection", src, stream

  if cl.onNewConnection.isNil():
    await rejectStop(stream, StatusV1.StopRelayRefused)
    return
  await sendStatus(stream, StatusV1.Success)
  # This sound redundant but the callback could, in theory, be set to nil during
  # sendStatus(Success) so it's safer to double check
  if cl.onNewConnection.isNil():
    await stream.close()
  else:
    await cl.onNewConnection(stream, 0, 0)

proc handleStreamV1(
    cl: RelayClient, stream: Stream
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  let decoded =
    try:
      RelayMessage.decode(await stream.readLp(RelayClientMsgSize))
    except LPStreamError as e:
      return err(e, RelayReadMessageCause)
  let msg = decoded.valueOr:
    await sendStatus(stream, StatusV1.MalformedMessage)
    return ok()
  trace "client circuit relay v1 handle stream", msg

  let typ = msg.msgType.valueOr:
    trace "Message type not set"
    await sendStatus(stream, StatusV1.MalformedMessage)
    return ok()

  case typ
  of RelayType.Hop:
    if cl.canHop:
      await cl.handleHop(stream, msg)
    else:
      await sendStatus(stream, StatusV1.HopCantSpeakRelay)
  of RelayType.Stop:
    await cl.handleStop(stream, msg)
  of RelayType.CanHop:
    if cl.canHop:
      await sendStatus(stream, StatusV1.Success)
    else:
      await sendStatus(stream, StatusV1.HopCantSpeakRelay)
  else:
    trace "Unexpected relay handshake", msgType = msg.msgType
    await sendStatus(stream, StatusV1.MalformedMessage)
  ok()

proc new*(
    T: typedesc[RelayClient],
    canHop: bool = false,
    reservationTTL: times.Duration = DefaultReservationTTL,
    limitDuration: uint32 = DefaultLimitDuration,
    limitData: uint64 = DefaultLimitData,
    heartbeatSleepTime: uint32 = DefaultHeartbeatSleepTime,
    maxCircuit: int = MaxCircuit,
    maxCircuitPerPeer: int = MaxCircuitPerPeer,
    msgSize: int = RelayClientMsgSize,
    circuitRelayV1: bool = false,
    hopReadTimeout: chronos.Duration = DefaultHopReadTimeout,
    allowStop: RelayStopAllowed = nil,
): T =
  let cl = T(
    allowStop: allowStop,
    canHop: canHop,
    reservationTTL: clampReservationTTL(reservationTTL),
    limit: Limit(duration: limitDuration, data: limitData),
    heartbeatSleepTime: heartbeatSleepTime,
    maxCircuit: maxCircuit,
    maxCircuitPerPeer: maxCircuitPerPeer,
    msgSize: msgSize,
    isCircuitRelayV1: circuitRelayV1,
    hopReadTimeout: hopReadTimeout,
  )
  proc dispatch(
      stream: Stream, proto: ProtoCodec
  ): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
    if proto == RelayV1Codec and cl.isCircuitRelayV1:
      await cl.handleStreamV1(stream)
    elif proto == RelayV2StopCodec:
      await cl.handleStopStreamV2(stream)
    elif proto == RelayV2HopCodec and cl.canHop:
      try:
        await cl.handleHopStreamV2(stream)
        ok()
      except LPStreamError as e:
        err(e)
    else:
      err(proto, RelayUnexpectedProtocolCause)

  proc handleStream(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    if not cl.started:
      await stream.reset()
      return
    defer:
      await stream.close()

    (await dispatch(stream, proto)).isOkOr:
      trace "error in client handler", err = error, stream

  cl.handler = handleStream
  # `Switch.mount` advertises all of these codecs.
  # List only the codecs that `dispatch` accepts.
  if cl.isCircuitRelayV1:
    cl.codecs.add(RelayV1Codec)
  if cl.canHop:
    cl.codecs.add(RelayV2HopCodec)
  cl.codecs.add(RelayV2StopCodec)
  cl

method start*(cl: RelayClient) {.async: (raises: [CancelledError]).} =
  if cl.canHop:
    await procCall Relay(cl).start()
  else:
    # `Relay.start` sets a process-wide gauge to its number of reservations, here 0.
    await procCall LPProtocol(cl).start()

method stop*(cl: RelayClient) {.async: (raises: []).} =
  if cl.canHop:
    await procCall Relay(cl).stop()
  else:
    await procCall LPProtocol(cl).stop()
