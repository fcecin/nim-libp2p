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
  let msg = DcutrMsg.decode(await stream.readLp(1024)).valueOrRaise(DcutrError)
  if msg.msgType != msgType:
    raise newException(
      DcutrError, "expected a " & $msgType & " message, received " & $msg.msgType
    )
  msg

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

proc punchTargets*(
    addrs: seq[MultiAddress],
    allowPrivateAddrs: bool,
    addressPolicy: PeerAddressPolicy = nil,
): seq[MultiAddress] {.raises: [LPError].} =
  ## The IP addresses in `addrs` that a peer can dial in a hole punch.
  addressPolicy.filterAddrs(
    getHolePunchableAddrs(addrs).filterIt(
      not DNS.matchPartial(it) and (allowPrivateAddrs or it.isPublicMA())
    )
  )

proc ownPunchTargets*(
    switch: Switch, allowPrivateAddrs: bool, addressPolicy: PeerAddressPolicy
): seq[MultiAddress] {.raises: [LPError].} =
  ## The addresses of this node for a hole punch, from the best source that has one.
  let manager = switch.addressManager
  # The second source is likely empty when this node is reachable.
  for proven in [manager.confirmedAddrs(), manager.mostObservedProtosAndPorts()]:
    let targets = punchTargets(proven, allowPrivateAddrs, addressPolicy)
    if targets.len > 0:
      return targets

  # The announce set honors withAnnouncedAddresses, UPnP and the autonat mappers.
  # `externalAddrFor` joins an observed IP address and a bound port, so it is a guess.
  # Behind a NAT that changes the port it is wrong, so it never replaces the set.
  let unproven =
    if switch.peerInfo.addrs.len > 0:
      switch.peerInfo.addrs
    else:
      manager.boundAddrs.mapIt(manager.externalAddrFor(it))
  punchTargets(unproven, allowPrivateAddrs, addressPolicy)

proc dialTargets*(
    addrs: seq[MultiAddress], transports: seq[Transport], limit: int
): seq[MultiAddress] =
  ## At most `limit` of `addrs`, without the ones that none of `transports` can dial.
  ## QUIC comes first, and a long list of one kind leaves places for the other kind.
  proc canDial(address: MultiAddress): bool =
    transports.anyIt(it.handles(address))

  let
    dialable = addrs.filterIt(canDial(it))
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
  ## The dialer runs one dial to a peer at a time, and a QUIC hole punch ends only when
  ## it is cancelled. Without its own time limit, it would keep out the other addresses.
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

  try:
    await dial(quicAddrs).wait(timeout div 2)
    return
  except DialFailedError as e:
    trace "Dcutr QUIC dial failed", peerId, addresses = quicAddrs, err = e.msg
  except AsyncTimeoutError:
    trace "Dcutr QUIC dial timed out", peerId, addresses = quicAddrs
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
