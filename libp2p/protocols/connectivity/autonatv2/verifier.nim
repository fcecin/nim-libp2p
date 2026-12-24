# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## An `AddressManager` verifier backed by AutoNATv2. It asks connected peers to
## dial each candidate back, and their votes decide its state.

{.push raises: [].}

import std/[sequtils, tables]
import results
import chronos, chronicles
import
  ../../../address_manager,
  ../../../crypto/crypto,
  ../../../errors,
  ../../../multiaddress,
  ../../../peerid,
  ../../../switch,
  ../../../utils/[future, ipaddr],
  ./client,
  ./types,
  ./utils

logScope:
  topics = "libp2p autonat"

const
  AskTimeout = 2 * DefaultDialTimeout ## Twice the time a server has to dial back.
  DialBackCloseTimeout = 1.seconds
    ## A server closes its dial-back connection soon after the reply.
  DefaultPositiveQuorum* = 1
  DefaultNegativeQuorum* = 3

type
  AutonatV2Verifier* = ref object of Verifier
    switch: Switch
    client: AutonatV2Client
    negativeQuorum: Positive
    positiveQuorum: Positive
    groupByIp: bool
    parallelQueries: bool
    skipPinholePeers: bool
    skipLanPeers: bool

  Voter = object
    peerId: PeerId
    group: string ## see `voteGroup`

  Ballot = ref object ## The votes on one address.
    address: MultiAddress
    asked: seq[Voter]
    pending: seq[Future[Opt[AddrState]].Raising([CancelledError])]
    confirmed: int
    unreachable: int

proc new*(
    T: typedesc[AutonatV2Verifier],
    switch: Switch,
    client: AutonatV2Client,
    negativeQuorum: Positive = DefaultNegativeQuorum,
    positiveQuorum: Positive = DefaultPositiveQuorum,
    groupByIp = true,
    parallelQueries = true,
    skipPinholePeers: bool = true,
    skipLanPeers: bool = true,
): T =
  ## The switch must mount `client`, which receives the dial back. With `groupByIp`,
  ## the peers of one public IPv4 address or IPv6 /56 share one vote. Without
  ## `parallelQueries`, a peer gets its request after the previous one replied.
  ## `skipPinholePeers` does not ask a peer that can dial back through an open connection.
  ## `skipLanPeers` does not ask a peer that this node dialed at an address without a
  ## public IP.
  client.setup(switch)
  T(
    switch: switch,
    client: client,
    negativeQuorum: negativeQuorum,
    positiveQuorum: positiveQuorum,
    groupByIp: groupByIp,
    parallelQueries: parallelQueries,
    skipPinholePeers: skipPinholePeers,
    skipLanPeers: skipLanPeers,
  )

func maxVoters(self: AutonatV2Verifier): int =
  ## The larger quorum, and one spare voter for an inconclusive reply.
  max(self.negativeQuorum, self.positiveQuorum) + 1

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

  if self.skipPinholePeers and self.switch.hasPinhole(peerId, testAddr):
    trace "Peer can dial back through an open connection", peerId, testAddr
    return false

  if self.skipLanPeers and self.switch.isInLocalNetwork(peerId):
    trace "Peer is in the local network", peerId, testAddr
    return false

  true

proc eligiblePeers(self: AutonatV2Verifier, testAddr: MultiAddress): seq[PeerId] =
  self.switch.connectedPeers(Direction.Out).filterIt(self.canVerify(it, testAddr))

proc voteGroup(self: AutonatV2Verifier, peerId: PeerId): string =
  ## The public network at which we dialed the peer. A peer without a public IP is
  ## a group of its own.
  if self.groupByIp:
    for muxer in self.switch.connManager.getConnections(peerId).get(@[]):
      muxer.connection.observedAddr.ifValue(address):
        address.getIp().ifValue(ip):
          if ip.unmapIPv4().isGlobalIP():
            return ip.networkGroup()
  "peer/" & $peerId

proc selectVoters(self: AutonatV2Verifier, ballot: Ballot): seq[Voter] =
  ## One random peer for each group without a vote, in random order. A host does
  ## not get more votes, or a better chance of one, from many peer IDs.
  var groups: Table[string, seq[PeerId]]
  for peerId in self.eligiblePeers(ballot.address):
    let group = self.voteGroup(peerId)
    if not ballot.asked.anyIt(it.peerId == peerId or it.group == group):
      groups.mgetOrPut(group, @[]).add(peerId)

  var voters: seq[Voter]
  for group, peers in groups:
    self.switch.rng.pickOne(peers).ifValue(peerId):
      voters.add(Voter(peerId: peerId, group: group))
  self.switch.rng.shuffle(voters)
  voters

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

proc askVoters(self: AutonatV2Verifier, ballot: Ballot, voters: seq[Voter]) =
  ## Sends as many requests as the limits and the free incoming slots allow.
  let maxPending =
    if self.parallelQueries:
      self.maxVoters()
    else:
      1
  for voter in voters:
    if ballot.asked.len >= self.maxVoters() or ballot.pending.len >= maxPending or
        not self.switch.hasEnoughIncomingSlots(dialBacks = ballot.pending.len + 1):
      break
    ballot.asked.add(voter)
    ballot.pending.add(self.askPeer(voter.peerId, ballot.address))

proc countReplies(ballot: Ballot) =
  for reply in ballot.pending.filterIt(it.completed()):
    reply.value().ifValue(state):
      case state
      of AddrState.Confirmed:
        ballot.confirmed.inc()
      of AddrState.Unreachable:
        ballot.unreachable.inc()
      of AddrState.Unverified:
        discard
  ballot.pending.keepItIf(not it.finished())

func canReachQuorum(self: AutonatV2Verifier, ballot: Ballot, voters: int): bool =
  let votesLeft = ballot.pending.len + min(voters, self.maxVoters() - ballot.asked.len)
  ballot.confirmed + votesLeft >= self.positiveQuorum or
    ballot.unreachable + votesLeft >= self.negativeQuorum

proc waitForDialBackClose(
    self: AutonatV2Verifier, ballot: Ballot
) {.async: (raises: [CancelledError]).} =
  ## Until its dial-back connection closes, a voter holds an incoming slot and is
  ## not eligible for the next address.
  var closing: seq[Future[void].Raising([CancelledError])]
  for voter in ballot.asked:
    for muxer in self.switch.connManager.getConnections(voter.peerId).get(@[]):
      if muxer.connection.dir == Direction.In:
        closing.add(muxer.connection.join())
  await closing.allFuturesWaitOrTimeout(DialBackCloseTimeout)

proc askForQuorum(
    self: AutonatV2Verifier, ballot: Ballot
): Future[Opt[AddrState]] {.async: (raises: [CancelledError]).} =
  ## Ends at the first quorum, and cancels the requests which are still open.
  defer:
    ballot.pending.cancelSoon()

  while true:
    if ballot.pending.len == 0 and not self.switch.hasEnoughIncomingSlots():
      # a voter which replied can still hold the slot of the next one
      await self.waitForDialBackClose(ballot)

    let voters = self.selectVoters(ballot)
    if not self.canReachQuorum(ballot, voters.len):
      trace "Too few peers for a quorum", address = ballot.address
      return Opt.none(AddrState)

    self.askVoters(ballot, voters)
    if ballot.pending.len == 0:
      trace "No incoming slots left, skipping verification", address = ballot.address
      return Opt.none(AddrState)

    discard await race(ballot.pending[0], ballot.pending[1 .. ^1])
    ballot.countReplies()
    if ballot.confirmed >= self.positiveQuorum:
      return Opt.some(AddrState.Confirmed)
    if ballot.unreachable >= self.negativeQuorum:
      return Opt.some(AddrState.Unreachable)

method verify*(
    self: AutonatV2Verifier, address: MultiAddress
): Future[Opt[AddrState]] {.async: (raises: [CancelledError]).} =
  ## `positiveQuorum` successful dial-backs confirm the address, and
  ## `negativeQuorum` failed ones make it unreachable. Each vote comes from a
  ## different group. With fewer votes, the state stays unchanged.
  let ballot = Ballot(address: address)
  let verdict = await self.askForQuorum(ballot)
  trace "Dial-back votes counted",
    address,
    asked = ballot.asked.len,
    confirmed = ballot.confirmed,
    unreachable = ballot.unreachable,
    verdict
  await self.waitForDialBackClose(ballot)
  verdict
