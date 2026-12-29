# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## An `AddressManager` verifier backed by AutoNATv2. It asks a connected peer to
## dial each candidate back.

{.push raises: [].}

import std/sequtils
import results
import chronos, chronicles
import
  ../../../address_manager,
  ../../../crypto/crypto,
  ../../../errors,
  ../../../multiaddress,
  ../../../peerid,
  ../../../switch,
  ./client,
  ./types,
  ./utils

logScope:
  topics = "libp2p autonat"

const
  AskTimeout = 2 * DefaultDialTimeout ## Twice the time a server has to dial back.
  DefaultNegativeQuorum* = 3

type AutonatV2Verifier* = ref object of Verifier
  switch: Switch
  client: AutonatV2Client
  negativeQuorum: Positive
  skipPinholePeers: bool
  skipLanPeers: bool

proc new*(
    T: typedesc[AutonatV2Verifier],
    switch: Switch,
    client: AutonatV2Client,
    negativeQuorum: Positive = DefaultNegativeQuorum,
    skipPinholePeers: bool = false,
    skipLanPeers: bool = true,
): T =
  ## The switch must mount `client`, which receives the dial back.
  ## A peer with a pinhole can dial back through an open connection.
  ## For QUIC, this means any peer with a QUIC connection.
  ## For TCP, this means a peer dialed from the listen port while unreachable.
  ## By default, the verifier asks pinhole peers only when no other peer is available.
  ## A server that dials back from a new socket gives a correct result there too.
  ## `skipPinholePeers` strictly excludes pinhole peers.
  ## A node with only pinhole peers cannot verify its address when it is true.
  ## `skipLanPeers` skips peers without a public IP.
  ## Set `skipLanPeers` to false on a private network to verify addresses via LAN peers.
  client.setup(switch)
  T(
    switch: switch,
    client: client,
    negativeQuorum: negativeQuorum,
    skipPinholePeers: skipPinholePeers,
    skipLanPeers: skipLanPeers,
  )

proc canVerify(self: AutonatV2Verifier, peerId: PeerId, testAddr: MultiAddress): bool =
  ## The dial back must take the same path as a dial from an unknown peer.
  if AutonatV2DialRequestCodec notin self.switch.peerStore[ProtoBook][peerId]:
    return false

  # A peer which dialed us proves nothing. It has a path to us already.
  if self.switch.hasIncomingConn(peerId):
    return false

  # A relayed connection cannot prove direct internet reachability.
  if self.switch.hasRelayedConn(peerId):
    trace "Peer is connected over a circuit relay", peerId, testAddr
    return false

  # Only peers outside the local network can prove Internet reachability.
  if self.skipLanPeers and self.switch.isInLocalNetwork(peerId):
    trace "Peer is in the local network", peerId, testAddr
    return false

  true

proc selectPeer(
    self: AutonatV2Verifier, excluded: openArray[PeerId], testAddr: MultiAddress
): Opt[PeerId] =
  let
    eligible = self.switch.connectedPeers(Direction.Out).filterIt(
        it notin excluded and self.canVerify(it, testAddr)
      )
    withoutPinhole = eligible.filterIt(not self.switch.hasPinhole(it, testAddr))
  if withoutPinhole.len > 0 or self.skipPinholePeers:
    return self.switch.rng.pickOne(withoutPinhole)

  if eligible.len > 0:
    trace "Each peer can dial back through an open connection", testAddr
  self.switch.rng.pickOne(eligible)

proc askPeer(
    self: AutonatV2Verifier, peerId: PeerId, address: MultiAddress
): Future[Opt[AddrState]] {.async: (raises: [CancelledError]).} =
  let reachability =
    try:
      (await self.client.sendDialRequest(peerId, @[address]).wait(AskTimeout)).reachability
    except CancelledError as e:
      raise e
    except AsyncTimeoutError:
      trace "DialRequest timed out", peerId, address
      return Opt.none(AddrState)
    except LPError as e:
      trace "DialRequest failed", peerId, err = e.msg, address
      return Opt.none(AddrState)

  case reachability
  of Reachable:
    Opt.some(AddrState.Confirmed)
  of NotReachable:
    Opt.some(AddrState.Unreachable)
  of Unknown:
    Opt.none(AddrState)

method verify*(
    self: AutonatV2Verifier, address: MultiAddress
): Future[Opt[AddrState]] {.async: (raises: [CancelledError]).} =
  ## Confirm on a successful dial-back; require `negativeQuorum` distinct negative replies
  ## to mark the address unreachable. Insufficient or inconclusive replies leave
  ## its state unchanged.
  var asked: seq[PeerId]
  var failures = 0
  for i in 0 ..< self.negativeQuorum:
    if not self.switch.hasEnoughIncomingSlots():
      trace "No incoming slots left, skipping verification", address
      return Opt.none(AddrState)

    let peerId = self.selectPeer(asked, address).valueOr:
      trace "No peer to ask", address
      return Opt.none(AddrState)
    asked.add(peerId)
    let verdict = await self.askPeer(peerId, address)
    if verdict == Opt.some(AddrState.Confirmed):
      return verdict
    if verdict == Opt.some(AddrState.Unreachable):
      inc failures
  if failures == self.negativeQuorum:
    return Opt.some(AddrState.Unreachable)
  Opt.none(AddrState)
