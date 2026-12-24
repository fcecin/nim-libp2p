# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import ../../../protocodec
import std/sequtils

import chronos, chronicles
import stew/objects
import protobuf_serialization, protobuf_serialization/std/enums
import results

import
  ../../../multiaddress,
  ../../../connmanager,
  ../../../errors,
  ../../../muxers/muxer,
  ../../../peeraddrpolicy,
  ../../../stream/connection,
  ../../../switch,
  ../../../transports/transport,
  ../../../utils/future,
  ../../../utils/protobuf,
  ../../../wire
import ../relay/relay

export multiaddress

logScope:
  topics = "libp2p hole-punching"

const
  DcutrCodec* = ProtoCodec("/libp2p/dcutr") ## Protocol id of DCUtR.
  DcutrConnectTimeout* = 15.seconds ## Default time limit for the dials of a hole punch.
  DcutrHandshakeTimeout* = 15.seconds
    ## Default time limit for each step of the handshake.
  DcutrPeerCooldown* = 30.seconds
    ## Default time between two hole punches that this node serves for one peer.
  DcutrMaxMessageSize* = 1024 ## The largest message that `receive` accepts.
  StreamCloseTimeout = 2.seconds ## Longest wait for the end of the stream at the peer.

# Implements https://github.com/libp2p/specs/blob/master/relay/DCUtR.md#rpc-messages

type
  MsgType* {.pure.} = enum
    Connect = 100
    Sync = 300

  DcutrMsg* {.proto2.} = object
    msgType* {.fieldNumber: 1, required, ext.}: MsgType
    addrs* {.fieldNumber: 2, ext.}: seq[MultiAddress]

  DcutrOutcome* {.pure.} = enum
    ## The result of a hole punch that did not fail.
    Upgraded ## A direct connection to the peer is open.
    Skipped ## This node or the peer has no address for a hole punch.

  DcutrError* = object of LPError

func shortLog*(msg: DcutrMsg): auto =
  (msgType: msg.msgType, addresses: msg.addrs.shortLog)

chronicles.formatIt(DcutrMsg):
  shortLog(it)

Protobuf.serializerFor([DcutrMsg], withMetrics = true, domain = "dcutr")

proc expectDcutrConnection*(
    connManager: ConnManager, peerId: PeerId, dir: Direction
): Future[Muxer].Raising([AlreadyExpectingConnectionError, CancelledError]) {.
    raises: [DcutrError]
.} =
  let expected = connManager.expectConnection(peerId, dir)
  if expected.failed() and expected.error() of AlreadyExpectingConnectionError:
    let err = expected.error()
    raise newException(DcutrError, err.msg, err)

  expected

proc send*(
    stream: Stream, msgType: MsgType, addrs: seq[MultiAddress]
) {.async: (raises: [CancelledError, LPStreamError]).} =
  let pb = DcutrMsg(msgType: msgType, addrs: addrs).encode()
  await stream.writeLp(pb)

proc receive*(
    stream: Stream, msgType: MsgType
): Future[DcutrMsg] {.async: (raises: [CancelledError, LPStreamError, DcutrError]).} =
  ## Reads the next message, which must have the type `msgType`.
  let msg =
    DcutrMsg.decode(await stream.readLp(DcutrMaxMessageSize)).valueOrRaise(DcutrError)
  if msg.msgType != msgType:
    raise newException(
      DcutrError, "expected a " & $msgType & " message, received " & $msg.msgType
    )
  msg

proc finish*(
    stream: Stream, succeeded: bool, handshakeTimeout: Duration
) {.async: (raises: []).} =
  ## Frees the stream of a hole punch in a limited time.
  ## After a `close`, the stream would stay until the peer closes its side too.
  if succeeded:
    await noCancel stream.retire(min(handshakeTimeout, StreamCloseTimeout))
  else:
    await noCancel stream.reset()

proc hasDirectConnection*(switch: Switch, peerId: PeerId): bool =
  ## True when an open connection to `peerId` uses no relay.
  switch.connManager.getConnections(peerId).valueOr(@[]).anyIt(
    not it.connection.closed and not it.connection.isRelayed()
  )

proc awaitDirectConnection(
    switch: Switch,
    peerId: PeerId,
    expected: Future[Muxer].Raising([AlreadyExpectingConnectionError, CancelledError]),
) {.async: (raises: [DialFailedError, CancelledError]).} =
  try:
    var muxer = await expected
    # A new relayed connection also ends the expectation, and it upgrades nothing.
    while muxer.connection.isRelayed():
      # No expectation was open since the relayed connection came.
      if switch.hasDirectConnection(peerId):
        return
      muxer = await switch.connManager.expectConnection(peerId, Direction.In)
  except AlreadyExpectingConnectionError as e:
    raise newException(DialFailedError, e.msg, e)

proc expectDirectConnection*(
    switch: Switch, peerId: PeerId
): Future[void].Raising([DialFailedError, CancelledError]) {.raises: [DcutrError].} =
  ## Completes when `peerId` opens a direct connection to this node.
  ## Until then, `ConnManager` accepts that connection above its limit for each peer.
  switch.awaitDirectConnection(
    peerId, switch.connManager.expectDcutrConnection(peerId, Direction.In)
  )

proc getHolePunchableAddrs*(
    addrs: seq[MultiAddress]
): seq[MultiAddress] {.raises: [LPError].} =
  var res = newSeq[MultiAddress]()
  for a in addrs:
    # This is necessary to also accept addrs like /ip4/198.51.100/tcp/1234/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N
    if [TCP, mapAnd(TCP_DNS, P2PPattern), mapAnd(TCP_IP, P2PPattern)].anyIt(it.match(a)):
      res.add(a[0 .. 1].tryGet())
    elif [QUIC_V1, mapAnd(QUIC_V1_DNS, P2PPattern), mapAnd(QUIC_V1_IP, P2PPattern)].anyIt(
      it.match(a)
    ):
      res.add(a[0 .. 2].tryGet())
  return res

func hasPrefix(ip, prefix: openArray[byte]): bool =
  ip.len >= prefix.len and ip.toOpenArray(0, prefix.high) == prefix

func isGlobalPunchIP(address: TransportAddress): bool =
  ## True for a global unicast address of one host.
  ## `isGlobal` also accepts multicast, 6to4, NAT64 and other embedded IPv4 addresses.
  const
    Nat64 = [0x00'u8, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] # 64:ff9b::/96
    Ipv4Compatible = default(array[12, byte]) # ::/96
    SixToFour = [0x20'u8, 0x02] # 2002::/16
  if not address.isGlobal():
    return false
  case address.family
  of AddressFamily.IPv4:
    address.address_v4[0] < 224 # 224.0.0.0/4 is multicast, 240.0.0.0/4 is reserved.
  of AddressFamily.IPv6:
    let ip = address.address_v6
    ip[0] != 0xff and # ff00::/8 is multicast.
    not (ip[0] == 0xfe and (ip[1] and 0xc0) == 0xc0) and # fec0::/10 is site-local.
    not ip.hasPrefix(SixToFour) and not ip.hasPrefix(Nat64) and
      not ip.hasPrefix(Ipv4Compatible)
  else:
    false

func isDialablePunchAddr*(ma: MultiAddress, allowPrivateAddrs: bool): bool =
  ## True for an IP address with a port, on a host that a peer can select safely.
  ## A name is never safe, because it can resolve to a private address.
  let address = initTAddress(ma).valueOr:
    return false
  address.family in {AddressFamily.IPv4, AddressFamily.IPv6} and ma.isDialableMA() and
    (allowPrivateAddrs or address.isGlobalPunchIP())

proc punchTargets*(
    addrs: seq[MultiAddress],
    allowPrivateAddrs: bool,
    addressPolicy: PeerAddressPolicy = nil,
): seq[MultiAddress] {.raises: [LPError].} =
  ## The IP addresses in `addrs` that a peer can dial in a hole punch.
  addressPolicy.filterAddrs(
    getHolePunchableAddrs(addrs).filterIt(it.isDialablePunchAddr(allowPrivateAddrs))
  )

proc allowedPunchTargets*(
    switch: Switch,
    addrs: seq[MultiAddress],
    allowPrivateAddrs: bool,
    addressPolicy: PeerAddressPolicy,
): seq[MultiAddress] {.raises: [LPError].} =
  ## The `punchTargets` that the policy of the peer store also accepts.
  switch.peerStore.addressPolicy.filterAddrs(
    punchTargets(addrs, allowPrivateAddrs, addressPolicy)
  )

proc fitConnectMsg*(addrs: seq[MultiAddress]): seq[MultiAddress] =
  ## The first addresses of `addrs` that fit in one Connect message.
  ## A peer refuses a message that is larger than `DcutrMaxMessageSize`.
  var fitting = addrs
  while fitting.len > 0:
    # `encode` of `DcutrMsg` would count each try in the metrics of the sent messages.
    let pb = Protobuf.encode(DcutrMsg(msgType: MsgType.Connect, addrs: fitting))
    if pb.len <= DcutrMaxMessageSize:
      break
    fitting.setLen(fitting.len - 1)
  fitting

proc ownPunchTargets*(
    switch: Switch, allowPrivateAddrs: bool, addressPolicy: PeerAddressPolicy
): seq[MultiAddress] {.raises: [LPError].} =
  ## The addresses of this node for a hole punch, from the best source that has one.
  proc targets(addrs: seq[MultiAddress]): seq[MultiAddress] {.raises: [LPError].} =
    switch.allowedPunchTargets(addrs, allowPrivateAddrs, addressPolicy).fitConnectMsg()

  let manager = switch.addressManager
  # The second source is likely empty when this node is reachable.
  # The announce set honors withAnnouncedAddresses, UPnP and the autonat mappers.
  for source in [
    manager.confirmedAddrs(),
    manager.mostObservedProtosAndPorts(),
    switch.peerInfo.addrs,
  ]:
    let found = targets(source)
    if found.len > 0:
      return found

  # `externalAddrFor` joins an observed IP address and a bound port, so it is a guess.
  # Behind a NAT that changes the port it is wrong, so it is the last source.
  # A node behind AutoRelay announces only relayed addresses, and needs this guess.
  targets(manager.boundAddrs.mapIt(manager.externalAddrFor(it)))

proc dialTargets*(
    addrs: seq[MultiAddress], transports: seq[Transport], limit: int
): seq[MultiAddress] =
  ## At most `limit` different addresses that one of `transports` can dial.
  ## QUIC comes first, and a long list of one kind leaves places for the other kind.
  proc canDial(address: MultiAddress): bool =
    transports.anyIt(it.handles(address))

  let
    dialable = addrs.filterIt(canDial(it)).deduplicate()
    quicAddrs = dialable.filterIt(QUIC_V1.match(it))
    otherAddrs = dialable.filterIt(not QUIC_V1.match(it))
    quicLimit = max(limit - otherAddrs.len, (limit + 1) div 2)
    quicTargets = quicAddrs[0 ..< min(quicAddrs.len, quicLimit)]
  quicTargets & otherAddrs[0 ..< min(otherAddrs.len, limit - quicTargets.len)]

proc dialInBatches(
    switch: Switch,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    dir: Direction,
    timeout: Duration,
) {.async: (raises: [DialFailedError, CancelledError]).} =
  ## Dials QUIC for at most half of `timeout`, and then the other addresses.
  ##
  ## The dialer runs one `connect` per peer at a time.
  ## A QUIC hole punch ends only when it is cancelled.
  ## Without its own time limit, it would keep out the other addresses.
  ## In one `connect` with `bypassBackoff`, the dials of the addresses overlap.
  proc dial(
      batch: seq[MultiAddress]
  ): Future[void] {.async: (raises: [DialFailedError, CancelledError], raw: true).} =
    switch.connect(
      peerId, batch, reuseConnection = false, dir = dir, bypassBackoff = true
    )

  if addrs.len == 0:
    raise newException(DialFailedError, "no transport can dial an address of the peer")

  let
    quicAddrs = addrs.filterIt(QUIC_V1.match(it))
    otherAddrs = addrs.filterIt(not QUIC_V1.match(it))
  if quicAddrs.len == 0 or otherAddrs.len == 0:
    await dial(addrs)
    return

  let quicDial = dial(quicAddrs)
  try:
    await quicDial.wait(timeout div 2)
  except DialFailedError as e:
    trace "Dcutr QUIC dial failed", peerId, addresses = quicAddrs, err = e.msg
  except AsyncTimeoutError:
    trace "Dcutr QUIC dial timed out", peerId, addresses = quicAddrs
  finally:
    # The dial holds the lock of the peer until its end.
    await noCancel quicDial.cancelAndWait()
  # The dial can also connect during its cancel.
  if not quicDial.completed():
    await dial(otherAddrs)

proc connectDirectly*(
    switch: Switch,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    dir: Direction,
    incoming: Future[void].Raising([DialFailedError, CancelledError]),
    timeout: Duration,
) {.async: (raises: [DcutrError, CancelledError]).} =
  ## Dials `addrs` until one dial succeeds, or until the peer connects (`incoming`).
  ## `dir` is the direction that a dialed connection gets on this node.
  trace "Dcutr starting direct dial attempts", peerId, addresses = addrs, dir, timeout
  let
    dialed = switch.dialInBatches(peerId, addrs, dir, timeout)
    futs = @[dialed, incoming]
  defer:
    trace "Dcutr cancelling remaining direct dial attempts", peerId
    await noCancel futs.cancelAndWait()
    trace "Dcutr finished direct dial cleanup", peerId

  let cause: ref CatchableError =
    try:
      discard await anyCompleted(futs).wait(timeout)
      trace "Dcutr connected directly to the remote peer", peerId
      return
    except AllFuturesFailedError as e:
      e
    except AsyncTimeoutError as e:
      # The wait for the peer goes on after the last dial fails, so it hides that failure.
      if dialed.failed():
        newException(AllFuturesFailedError, "all direct dial attempts failed")
      else:
        e

  let reason = if cause of AllFuturesFailedError: "failed" else: "timed out"
  raise newException(
    DcutrError,
    "Dcutr could not connect to the remote peer, all connect attempts " & reason,
    cause,
  )
