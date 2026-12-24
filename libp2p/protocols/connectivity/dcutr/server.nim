# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/tables
import results, chronos, chronicles

import core
import
  ../../protocol, ../../../peeraddrpolicy, ../../../stream/connection, ../../../switch
import ../relay/relay

export chronicles, DcutrError, DcutrOutcome

const MaxTrackedPeers = 1024
  ## Limits the memory for the cooldown, because a peer can use many peer IDs.

type
  DcutrStreamHandler* = proc(dcutr: Dcutr, stream: Stream): Future[void] {.
    async: (raises: [CancelledError])
  .} ## Serves a hole punch stream, usually with `tryServeSync`.

  Dcutr* = ref object of LPProtocol
    switch: Switch
    connectTimeout: Duration
    maxDialableAddrs: int
    allowPrivateAddrs: bool
    addressPolicy*: PeerAddressPolicy
      ## Selects the addresses that this node sends and dials.
      ## Nil accepts all of them.
      ## The policy of the peer store also applies to these addresses.
    handshakeTimeout*: Duration
      ## Limits each step of the handshake, because a peer can stop its messages.
    peerCooldown: Duration
      ## Each served hole punch dials the addresses that the peer selects.
      ## Thus a peer must wait for this time before its next one.
    lastAttempt: Table[PeerId, Moment]

logScope:
  topics = "libp2p hole-punching"

proc answer(
    self: Dcutr, stream: Stream, ourDialableAddrs: seq[MultiAddress]
) {.async: (raises: [CancelledError, AsyncTimeoutError, LPError]).} =
  ## Sends the addresses of this node, and waits for the Sync message.
  await stream.send(MsgType.Connect, ourDialableAddrs).wait(self.handshakeTimeout)
  trace "Dcutr receiver sent a Connect message back"
  discard await stream.receive(MsgType.Sync).wait(self.handshakeTimeout)
  trace "Dcutr receiver received a Sync message"

proc serveSync(
    self: Dcutr, stream: Stream
): Future[DcutrOutcome] {.
    async: (raises: [CancelledError, AsyncTimeoutError, LPError])
.} =
  ## Answers with the addresses of this node, and dials the peer after its Sync message.
  let switch = self.switch
  let connectMsg = await stream.receive(MsgType.Connect).wait(self.handshakeTimeout)
  trace "Dcutr receiver received a Connect message", connectMsg

  let ourDialableAddrs =
    switch.ownPunchTargets(self.allowPrivateAddrs, self.addressPolicy)
  if ourDialableAddrs.len == 0:
    trace "Aborting Dcutr because the receiver has no supported dialable addresses"
    return DcutrOutcome.Skipped

  let peerDialableAddrs = switch.allowedPunchTargets(
    connectMsg.addrs, self.allowPrivateAddrs, self.addressPolicy
  )

  # Expected DCUtR connections bypass the per-peer limit, not the global one.
  trace "Dcutr receiver registering expected connections", remotePeerId = stream.peerId
  let expectedIncoming = switch.expectDirectConnection(stream.peerId)
  defer:
    await noCancel expectedIncoming.cancelAndWait()

  if peerDialableAddrs.len == 0:
    trace "Dcutr receiver only waits, because the initiator has no dialable addresses",
      addresses = connectMsg.addrs
    try:
      await self.answer(stream, ourDialableAddrs)
    except AsyncTimeoutError, LPError:
      trace "Dcutr receiver got no Sync message", err = getCurrentExceptionMsg()
      await stream.reset()
      return DcutrOutcome.Skipped
    # The peer dials this node after its Sync message.
    discard await expectedIncoming.withTimeout(self.connectTimeout)
    return
      if expectedIncoming.completed(): DcutrOutcome.Upgraded else: DcutrOutcome.Skipped

  let expectedOutgoing =
    switch.connManager.expectDcutrConnection(stream.peerId, Direction.Out)
  defer:
    await noCancel expectedOutgoing.cancelAndWait()

  await self.answer(stream, ourDialableAddrs)

  # Without a target, this node still waits, because the peer can connect to it.
  await switch.connectDirectly(
    stream.peerId,
    dialTargets(peerDialableAddrs, switch.transports, self.maxDialableAddrs),
    Direction.Out,
    expectedIncoming,
    self.connectTimeout,
  )
  DcutrOutcome.Upgraded

proc serve(
    self: Dcutr, stream: Stream
): Future[Result[DcutrOutcome, ref DcutrError]] {.async: (raises: [CancelledError]).} =
  ## Runs `serveSync`, and makes a `DcutrError` from each failure.
  var served = false
  defer:
    await noCancel stream.finish(served, self.handshakeTimeout)

  try:
    let outcome = await self.serveSync(stream)
    served = true
    ok(outcome)
  except CancelledError as e:
    trace "cancelled Dcutr receiver"
    raise e
  except AsyncTimeoutError as e:
    trace "Dcutr receiver handshake timed out", timeout = self.handshakeTimeout
    err(newException(DcutrError, "Dcutr receiver handshake timed out", e))
  except LPError as e:
    trace "Dcutr receiver could not connect to the remote peer", err = e.msg
    err(
      newException(
        DcutrError, "Dcutr receiver could not connect to the remote peer: " & e.msg, e
      )
    )

proc isCoolingDown*(self: Dcutr, peerId: PeerId): bool =
  ## True when this node served a hole punch of `peerId` a short time ago.
  if self.peerCooldown <= ZeroDuration:
    return false
  self.lastAttempt.withValue(peerId, last):
    return Moment.now() - last[] < self.peerCooldown
  false

proc recordAttempt(self: Dcutr, peerId: PeerId) =
  ## Starts the cooldown of `peerId`.
  ## In a full table, it replaces the expired entries, or else the oldest one.
  if self.peerCooldown <= ZeroDuration:
    return
  let now = Moment.now()
  if self.lastAttempt.len >= MaxTrackedPeers and peerId notin self.lastAttempt:
    var
      expired: seq[PeerId]
      oldest: PeerId
      oldestTime = now
    for id, last in self.lastAttempt:
      if now - last >= self.peerCooldown:
        expired.add(id)
      if last <= oldestTime:
        oldest = id
        oldestTime = last
    if expired.len == 0:
      expired.add(oldest)
    for id in expired:
      self.lastAttempt.del(id)
  self.lastAttempt[peerId] = now

proc tryServeSync*(
    self: Dcutr, stream: Stream
): Future[Opt[Result[DcutrOutcome, ref DcutrError]]] {.
    async: (raises: [CancelledError])
.} =
  ## Serves a hole punch that the peer of `stream` starts.
  ## None when this node ignores it.
  ## Then the peer is not relayed-only, or its cooldown did not end.
  let peerId = stream.peerId
  # Hole punching upgrades a relayed-only peer; elsewhere a Connect would only
  # make us dial addresses of the remote's choosing.
  if not stream.isRelayed() or self.switch.hasDirectConnection(peerId):
    trace "Ignoring Dcutr Connect: the peer is not relayed-only", remotePeerId = peerId
    await stream.reset()
    return Opt.none(Result[DcutrOutcome, ref DcutrError])

  if self.isCoolingDown(peerId):
    trace "Ignoring Dcutr Connect: the peer must wait", remotePeerId = peerId
    await stream.reset()
    return Opt.none(Result[DcutrOutcome, ref DcutrError])

  self.recordAttempt(peerId)
  var served = await self.serve(stream)
  # The peer can also connect during the handshake, and then it can end the stream.
  if self.switch.hasDirectConnection(peerId):
    served.ok(DcutrOutcome.Upgraded)
  Opt.some(served)

proc new*(
    T: typedesc[Dcutr],
    switch: Switch,
    connectTimeout = DcutrConnectTimeout,
    maxDialableAddrs = 8,
    allowPrivateAddrs = false,
    addressPolicy: PeerAddressPolicy = nil,
    handshakeTimeout = DcutrHandshakeTimeout,
    peerCooldown = DcutrPeerCooldown,
    onStream: DcutrStreamHandler = nil,
): T =
  ## `peerCooldown` is the time between two hole punches of one peer.
  ## Zero disables it.
  ## `onStream` replaces the default handler of a stream, which calls `tryServeSync`.
  let self = T(
    switch: switch,
    connectTimeout: connectTimeout,
    maxDialableAddrs: maxDialableAddrs,
    allowPrivateAddrs: allowPrivateAddrs,
    addressPolicy: addressPolicy,
    handshakeTimeout:
      if handshakeTimeout > ZeroDuration: handshakeTimeout else: DcutrHandshakeTimeout,
    peerCooldown: peerCooldown,
  )
  self.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    if onStream.isNil():
      discard await self.tryServeSync(stream)
    else:
      await onStream(self, stream)
  self.codec = DcutrCodec
  self
