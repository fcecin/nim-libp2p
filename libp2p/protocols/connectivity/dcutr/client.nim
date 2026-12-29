# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import results
import chronos, chronicles

import core
import
  ../../protocol, ../../../peeraddrpolicy, ../../../stream/connection, ../../../switch

export DcutrError, DcutrOutcome

type DcutrClient* = ref object
  connectTimeout: Duration
  maxDialableAddrs: int
  allowPrivateAddrs: bool
  addressPolicy*: PeerAddressPolicy
    ## Selects the addresses that this node sends and dials. Nil accepts all of them.
    ## The policy of the peer store also applies to these addresses.
  handshakeTimeout*: Duration
    ## Limits each step of the handshake, because a peer can stop its answers.

logScope:
  topics = "libp2p hole-punching"

proc new*(
    T: typedesc[DcutrClient],
    connectTimeout = DcutrConnectTimeout,
    maxDialableAddrs = 8,
    allowPrivateAddrs = false,
    addressPolicy: PeerAddressPolicy = nil,
    handshakeTimeout = DcutrHandshakeTimeout,
): T =
  return T(
    connectTimeout: connectTimeout,
    maxDialableAddrs: maxDialableAddrs,
    allowPrivateAddrs: allowPrivateAddrs,
    addressPolicy: addressPolicy,
    handshakeTimeout:
      if handshakeTimeout > ZeroDuration: handshakeTimeout else: DcutrHandshakeTimeout,
  )

func connectTimeout*(self: DcutrClient): Duration =
  self.connectTimeout

proc sync(
    self: DcutrClient,
    switch: Switch,
    stream: Stream,
    ourDialableAddrs: seq[MultiAddress],
): Future[DcutrOutcome] {.
    async: (raises: [CancelledError, AsyncTimeoutError, LPError])
.} =
  ## Exchanges the addresses with the peer, and then dials at the same time as the peer.
  await stream.send(MsgType.Connect, ourDialableAddrs).wait(self.handshakeTimeout)
  trace "Dcutr initiator sent a Connect message"
  let rttStart = Moment.now()
  let connectAnswer = await stream.receive(MsgType.Connect).wait(self.handshakeTimeout)
  let halfRtt = (Moment.now() - rttStart) div 2'i64
  trace "Dcutr initiator received a Connect message back", connectAnswer

  let peerDialableAddrs = switch.allowedPunchTargets(
    connectAnswer.addrs, self.allowPrivateAddrs, self.addressPolicy
  )
  if peerDialableAddrs.len == 0:
    trace "Aborting Dcutr because the receiver has no supported dialable addresses",
      addresses = connectAnswer.addrs
    return DcutrOutcome.Skipped

  # Expected DCUtR connections bypass ConnManager limits.
  trace "Dcutr initiator registering expected incoming connection",
    remotePeerId = stream.peerId
  let expectedIncoming = switch.expectDirectConnection(stream.peerId)
  defer:
    await noCancel expectedIncoming.cancelAndWait()

  await stream.send(MsgType.Sync, @[]).wait(self.handshakeTimeout)
  trace "Dcutr initiator sent a Sync message"
  # Delay by half the measured RTT so both peers dial simultaneously.
  await sleepAsync(halfRtt) #nolint

  # Without a target, this node still waits, because the peer can dial it.
  await switch.connectDirectly(
    stream.peerId,
    dialTargets(peerDialableAddrs, switch.transports, self.maxDialableAddrs),
    Direction.In,
    expectedIncoming,
    self.connectTimeout,
  )
  DcutrOutcome.Upgraded

proc punch(
    self: DcutrClient, switch: Switch, remotePeerId: PeerId, addrs: seq[MultiAddress]
): Future[Result[DcutrOutcome, ref DcutrError]] {.async: (raises: [CancelledError]).} =
  ## Runs `sync` on a new stream. Each failure becomes a `DcutrError`.
  logScope:
    peerId = switch.peerId

  var
    stream: Stream
    synced = false
  defer:
    if not stream.isNil():
      await noCancel stream.finish(synced, self.handshakeTimeout)

  try:
    let ourDialableAddrs = switch
      .allowedPunchTargets(addrs, self.allowPrivateAddrs, self.addressPolicy)
      .fitConnectMsg()
    if ourDialableAddrs.len == 0:
      trace "Aborting Dcutr because the initiator has no supported dialable addresses",
        addresses = addrs
      return ok(DcutrOutcome.Skipped)

    stream = await switch.dial(remotePeerId, DcutrCodec).wait(self.handshakeTimeout)
    let outcome = await self.sync(switch, stream, ourDialableAddrs)
    synced = true
    ok(outcome)
  except DcutrError as e:
    trace "Dcutr initiator failed", err = e.msg
    err(e)
  except AsyncTimeoutError as e:
    trace "Dcutr initiator handshake timed out", timeout = self.handshakeTimeout
    err(newException(DcutrError, "Dcutr initiator handshake timed out", e))
  except LPError as e:
    trace "Unexpected error when Dcutr initiator tried to connect to the remote peer",
      err = e.msg
    err(
      newException(
        DcutrError,
        "Unexpected error when Dcutr initiator tried to connect to the remote peer: " &
          e.msg,
        e,
      )
    )

proc tryStartSyncWithOutcome*(
    self: DcutrClient, switch: Switch, remotePeerId: PeerId, addrs: seq[MultiAddress]
): Future[Result[DcutrOutcome, ref DcutrError]] {.async: (raises: [CancelledError]).} =
  ## Starts a hole punch with `remotePeerId`, and sends `addrs` as the addresses of
  ## this node. Keep the relayed connection open unless the outcome is `Upgraded`.
  let
    wasDirect = switch.hasDirectConnection(remotePeerId)
    punched = await self.punch(switch, remotePeerId, addrs)
  # The peer can also connect during the handshake, and then it refuses the hole punch.
  if not wasDirect and switch.hasDirectConnection(remotePeerId):
    return ok(DcutrOutcome.Upgraded)
  punched

proc tryStartSync*(
    self: DcutrClient, switch: Switch, remotePeerId: PeerId, addrs: seq[MultiAddress]
): Future[Result[void, ref DcutrError]] {.async: (raises: [CancelledError]).} =
  ## `tryStartSyncWithOutcome` for a caller that does not need the outcome.
  ## A skipped hole punch is also `ok`, so `ok` does not prove a direct connection.
  let synced = await self.tryStartSyncWithOutcome(switch, remotePeerId, addrs)
  if synced.isErr():
    return err(synced.error)
  ok()

proc startSync*(
    self: DcutrClient, switch: Switch, remotePeerId: PeerId, addrs: seq[MultiAddress]
) {.async: (raises: [DcutrError, CancelledError]).} =
  let synced = await self.tryStartSync(switch, remotePeerId, addrs)
  synced.isOkOr:
    raise error
