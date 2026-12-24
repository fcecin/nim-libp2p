# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import results, chronos, chronicles

import core
import
  ../../protocol,
  ../../../peeraddrpolicy,
  ../../../peerstore,
  ../../../stream/connection,
  ../../../switch
import ../relay/relay

export chronicles, DcutrError, DcutrOutcome

type Dcutr* = ref object of LPProtocol
  switch: Switch
  connectTimeout: Duration
  maxDialableAddrs: int
  allowPrivateAddrs: bool
  addressPolicy*: PeerAddressPolicy
    ## Selects the addresses that this node sends and dials. Nil accepts all of them.
    ## The policy of the peer store also applies to the addresses that this node dials.
  handshakeTimeout*: Duration
    ## Limits each step of the handshake, because a peer can stop its messages.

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

  let peerDialableAddrs = switch.peerStore.addressPolicy.filterAddrs(
    punchTargets(connectMsg.addrs, self.allowPrivateAddrs, self.addressPolicy)
  )
  if peerDialableAddrs.len == 0:
    trace "Aborting Dcutr because the initiator has no supported dialable addresses",
      addresses = connectMsg.addrs
    try:
      # The peer can still dial this node.
      await self.answer(stream, ourDialableAddrs)
    except AsyncTimeoutError, LPError:
      trace "Dcutr receiver got no Sync message", err = getCurrentExceptionMsg()
      await stream.reset()
    return DcutrOutcome.Skipped

  # Expected DCUtR connections bypass the per-peer limit, not the global one.
  trace "Dcutr receiver registering expected connections", remotePeerId = stream.peerId
  let expectedIncoming = switch.expectDirectConnection(stream.peerId)
  defer:
    await noCancel expectedIncoming.cancelAndWait()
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
  # Identify stored the punched address as the last one that this node dialed.
  # The NAT of the peer drops a later dial to it, so no dial must prefer it.
  switch.peerStore[LastSeenOutboundBook][stream.peerId] = Opt.none(MultiAddress)
  DcutrOutcome.Upgraded

proc serve(
    self: Dcutr, stream: Stream
): Future[Result[DcutrOutcome, ref DcutrError]] {.async: (raises: [CancelledError]).} =
  ## Runs `serveSync`, and makes a `DcutrError` from each failure.
  var served = false
  defer:
    if not served:
      # After a `close`, the stream stays until the peer closes its side too.
      await stream.reset()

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

proc tryServeSync*(
    self: Dcutr, stream: Stream
): Future[Opt[Result[DcutrOutcome, ref DcutrError]]] {.
    async: (raises: [CancelledError])
.} =
  ## Serves a hole punch that the peer of `stream` starts.
  ## None when this node ignores it, because the peer is not relayed-only.
  let peerId = stream.peerId
  # Hole punching upgrades a relayed-only peer; elsewhere a Connect would only
  # make us dial addresses of the remote's choosing.
  if not stream.isRelayed() or self.switch.hasDirectConnection(peerId):
    trace "Ignoring Dcutr Connect: the peer is not relayed-only", remotePeerId = peerId
    await stream.reset()
    return Opt.none(Result[DcutrOutcome, ref DcutrError])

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
): T =
  let self = T(
    switch: switch,
    connectTimeout: connectTimeout,
    maxDialableAddrs: maxDialableAddrs,
    allowPrivateAddrs: allowPrivateAddrs,
    addressPolicy: addressPolicy,
    handshakeTimeout: handshakeTimeout,
  )
  self.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    discard await self.tryServeSync(stream)
  self.codec = DcutrCodec
  self
