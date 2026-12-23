# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import std/[sequtils, tables]

import pkg/[chronos, chronicles, metrics]
import ./results

import
  dial,
  dial_backoff,
  dialcandidate,
  peerid,
  peerinfo,
  peerstore,
  peeraddrpolicy,
  multicodec,
  multiaddress,
  muxers/muxer,
  multistream,
  connmanager,
  stream/connection,
  transports/transport,
  nameresolving/nameresolver,
  rankeddial,
  upgrademngrs/upgrade,
  utils/[future, metrics_helpers],
  errors

export dial, dial_backoff, errors, results, MaxDialCandidates, MaxParallelDials

const
  DialerPeerDialCause = "peer dial failed"
  DialerStoreMuxerCause = "failed storeMuxer in finishUpgrade"
  DialerIdentifyCause = "failed identify in finishUpgrade"
  DialerNoAddressesCause = "no addresses to dial in establishConnection"
  DialerBackoffCause = "peer on dial backoff in establishConnection"
  DialerOutgoingSlotCause = "failed getOutgoingSlot in establishConnection"
  DialerNoLinkCause = "Unable to establish outgoing link in establishConnection"
  DialerDialSelfCause = "internalConnect can't dial self!"

logScope:
  topics = "libp2p dialer"

declareCounter(libp2p_total_dial_attempts, "transport dial attempts started")
declareCounter(
  libp2p_successful_dials,
  "transport dial attempts that succeeded before connection upgrade",
)
declareCounter(
  libp2p_failed_dials, "transport dial attempts that failed before connection upgrade"
)
declarePublicHistogram libp2p_dial_duration_ms,
  "dial and connection upgrade duration in milliseconds",
  ["result"],
  buckets =
    [10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0]
declarePublicHistogram libp2p_dial_duration_seconds,
  "dial and connection upgrade duration in seconds",
  ["result"],
  buckets = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0]

const DefaultDialerTimeout* = 30.seconds
  ## Budget for reaching one peer. Every address it advertises shares it, and
  ## identify gets the same budget again once a connection stands. The transport
  ## dial and the upgrade have no bound of their own, so without this a remote
  ## that goes quiet mid-handshake holds the peer's dial lock forever.

type
  DialReach* = ref object
    ## Shared by every address of one dial, so the peer answers for a real dial only.
    dialed: bool
    attempted, succeeded, failed, cancelled: int

  DialLock = ref object
    lock: AsyncLock
    users: int ## dials holding or waiting for `lock`

  Dialer* = ref object of Dial
    localPeerId: PeerId
    connManager: ConnManager
    dialLocks: Table[PeerId, DialLock]
    dialTimeout: Duration
    transports: seq[Transport]
    peerStore: PeerStore
    nameResolver: NameResolver
    ms: MultistreamSelect
    dialRanking: bool ## overlap the name lookups with the dials, and rank the dials
    dialBackoff: Opt[DialBackoff] ## none unless the switch opted in
    ongoingReleaseOnClose: seq[Future[void].Raising([])]

proc transportFor(self: Dialer, address: MultiAddress): Opt[Transport] =
  for transport in self.transports:
    if transport.handles(address):
      return Opt.some(transport)
  Opt.none(Transport)

proc onBackoff(self: Dialer, address: MultiAddress, peerId: Opt[PeerId]): bool =
  self.dialBackoff.ifValue(backoff):
    return backoff.blocked(backoffKey(address, peerId))
  false

func backoffToRecord(self: Dialer, bypassBackoff: bool): Opt[DialBackoff] =
  ## None for a dial that bypasses the backoff.
  ## A remote peer selects the addresses of that dial, and it must not fill the table.
  if bypassBackoff:
    Opt.none(DialBackoff)
  else:
    self.dialBackoff

proc closeAbandoned[T: RawConn | Muxer, E](
    fut: InternalRaisesFuture[T, E]
) {.async: (raises: []).} =
  ## Ends a dial step that the caller gave up, and closes the result of the step.
  ## A step can complete at the same time as its deadline or its cancel.
  await noCancel fut.cancelAndWait()
  if fut.completed():
    let connected = fut.value()
    if not connected.isNil():
      await noCancel connected.close()

proc dialAndUpgrade*(
    self: Dialer,
    peerId: Opt[PeerId],
    hostname: string,
    addrs: MultiAddress,
    dir = Direction.Out,
    deadline = Moment.now() + self.dialTimeout,
    forceDial = false,
    reach = DialReach(),
    bypassBackoff = false,
    recordAddress = true,
    ephemeral = false,
): Future[Muxer] {.async: (raises: [CancelledError]).} =
  ## Dial one resolved address, below candidate selection. Nil when no transport connects.
  ## With `recordAddress`, the peer store keeps an address that connects as verified.
  ## An `ephemeral` dial uses a socket that no other connection uses.

  let transport = self.transportFor(addrs).valueOr:
    return nil

  # Coordinated dials can bypass backoff without bypassing connection limits.
  if not (forceDial or bypassBackoff) and self.onBackoff(addrs, peerId):
    return nil

  reach.dialed = true
  reach.attempted.inc()
  let dialStarted = Moment.now()
  var attemptOutcome = "cancelled"
  defer:
    case attemptOutcome
    of "succeeded":
      reach.succeeded.inc()
    of "failed":
      reach.failed.inc()
    else:
      reach.cancelled.inc()
      libp2p_dial_duration_ms.observe(
        (Moment.now() - dialStarted).milliseconds, labelValues = ["cancelled"]
      )
      libp2p_dial_duration_seconds.observeDuration(dialStarted, ["cancelled"])

  trace "Address dial started", peerId, address = addrs, hostname
  libp2p_total_dial_attempts.inc()
  let dialFut =
    if ephemeral:
      transport.dialEphemeral(hostname, addrs, peerId)
    else:
      transport.dial(hostname, addrs, peerId, dir)
  let dialed =
    try:
      dialFut.awaitWithDeadline(deadline)
    except CancelledError as e:
      await noCancel dialFut.closeAbandoned()
      trace "Address dial canceled", err = e.msg, peerId, address = addrs
      raise e
    except CatchableError as e:
      await noCancel dialFut.closeAbandoned()
      attemptOutcome = "failed"
      trace "Address dial failed", err = e.msg, peerId, address = addrs, hostname
      libp2p_failed_dials.inc()
      libp2p_dial_duration_ms.observe(
        (Moment.now() - dialStarted).milliseconds, labelValues = ["failed"]
      )
      libp2p_dial_duration_seconds.observeDuration(dialStarted, ["failed"])
      self.backoffToRecord(bypassBackoff).ifValue(backoff):
        backoff.recordFailure(backoffKey(addrs, peerId))
      return nil # Try the next address

  libp2p_successful_dials.inc()

  # A DCUtR simultaneous dial leaves both sides Outbound, so the initiator takes `dir`.
  dialed.dir = dir
  let upgradeFut = transport.upgrade(dialed, peerId)
  let mux =
    try:
      upgradeFut.awaitWithDeadline(deadline)
    except CancelledError as e:
      await noCancel upgradeFut.closeAbandoned()
      await noCancel dialed.close()
      raise e
    except CatchableError as e:
      # Another transport for the same address fails the same way, so give this one up.
      await noCancel upgradeFut.closeAbandoned()
      await noCancel dialed.close()
      attemptOutcome = "failed"
      trace "Connection upgrade failed", err = e.msg, peerId, address = addrs, hostname
      if dialed.dir == Direction.Out:
        libp2p_failed_upgrades_outgoing.inc()
      else:
        libp2p_failed_upgrades_incoming.inc()
      libp2p_dial_duration_ms.observe(
        (Moment.now() - dialStarted).milliseconds, labelValues = ["upgrade_failed"]
      )
      libp2p_dial_duration_seconds.observeDuration(dialStarted, ["upgrade_failed"])
      self.backoffToRecord(bypassBackoff).ifValue(backoff):
        backoff.recordFailure(backoffKey(addrs, peerId))

      # Try other address
      return nil

  doAssert not isNil(mux), "connection died after upgrade " & $dialed.dir
  attemptOutcome = "succeeded"
  trace "Peer connection established", peerId = mux.connection.peerId, address = addrs
  libp2p_dial_duration_ms.observe(
    (Moment.now() - dialStarted).milliseconds, labelValues = ["success"]
  )
  libp2p_dial_duration_seconds.observeDuration(dialStarted, ["success"])

  self.backoffToRecord(bypassBackoff).ifValue(backoff):
    backoff.recordSuccess(backoffKey(addrs, peerId))

  if recordAddress:
    let filtered = self.peerStore.addressPolicy.filterAddrs(@[addrs])
    if filtered.len > 0:
      self.peerStore[AddressBook].markConnected(mux.connection.peerId, filtered[0])

  mux

proc expandDnsAddr(
    self: Dialer, peerId: Opt[PeerId], address: MultiAddress, deadline: Moment
): Future[LPResult[seq[(MultiAddress, Opt[PeerId])]]] {.
    async: (raises: [CancelledError])
.} =
  if not address.containsDnsComponent():
    return ok(@[(address, peerId)])
  if isNil(self.nameResolver):
    warn "Can't resolve DNS multiaddress without NameResolver", address
    return ok(newSeq[(MultiAddress, Opt[PeerId])]())

  trace "Address resolution started"
  # Prune other peers before recursion while allowing records without peer IDs.
  # Recursive lookups share the dial deadline.
  let resolved =
    try:
      self.nameResolver.resolveDnsAddr(address, peerId = peerId).awaitWithDeadline(
        deadline
      )
    except AsyncTimeoutError:
      trace "DNSADDR resolution timed out", address
      return ok(newSeq[(MultiAddress, Opt[PeerId])]())
    except MaError as e:
      return err(e)
    except TransportAddressError as e:
      return err(e)

  trace "Address resolution completed",
    originalAddresses = address, resolvedAddresses = resolved

  var addrs: seq[(MultiAddress, Opt[PeerId])]
  for resolvedAddress in resolved:
    let lastPart = ?resolvedAddress[^1]
    if lastPart.protoCode.containsValue(multiCodec("p2p")):
      let addrPeerId = PeerId.init(?lastPart.protoArgument()).valueOr:
        return err(error)
      # Keep the requested peer constraint after recursive DNSADDR resolution.
      if peerId.isSome and peerId.get() != addrPeerId:
        trace "Resolved address skipped because it names another peer",
          peerId, address = resolvedAddress
        continue
      addrs.add((?resolvedAddress[0 ..^ 2], Opt.some(addrPeerId)))
    else:
      addrs.add((resolvedAddress, peerId))
  ok(addrs)

proc resolveWithDeadline(
    self: Dialer, address: MultiAddress, deadline: Moment
): Future[seq[MultiAddress]] {.
    async: (raises: [CancelledError, MaError, TransportAddressError])
.} =
  ## Empty when the resolver has no answer left in the dial's budget.
  if isNil(self.nameResolver):
    return @[address]
  try:
    self.nameResolver.resolveMAddress(address).awaitWithDeadline(deadline)
  except AsyncTimeoutError:
    trace "Address resolution timed out", address
    @[]

proc tryExpandDnsAddr(
    self: Dialer, peerId: Opt[PeerId], address: MultiAddress, deadline: Moment
): Future[seq[(MultiAddress, Opt[PeerId])]] {.async: (raises: [CancelledError]).} =
  ## Empty when the record is unusable, so one bad record cannot fail the dial.
  (await self.expandDnsAddr(peerId, address, deadline)).valueOr:
    trace "Address skipped after DNSADDR expansion failed", err = error, peerId, address
    @[]

proc tryResolve(
    self: Dialer, address: MultiAddress, deadline: Moment
): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
  ## Empty when the name does not resolve, so one bad name cannot fail the dial.
  try:
    await self.resolveWithDeadline(address, deadline)
  except CancelledError as e:
    raise e
  except CatchableError as e:
    trace "Address skipped after name resolution failed", err = e.msg, address
    @[]

proc normalizedDialAddrs(
    peerId: Opt[PeerId], addrs: seq[MultiAddress]
): seq[MultiAddress] =
  if peerId.isSome:
    addrs.mapIt(it.stripPeerId)
  else:
    addrs

func fromNameLookup(candidate: DialCandidate): bool =
  ## Named directly, or reached through the dnsaddr chain that named it.
  candidate.fromName or candidate.address.containsDnsComponent()

proc expandCandidate(
    self: Dialer, candidate: DialCandidate, deadline: Moment
): Future[seq[DialCandidate]] {.async: (raises: [CancelledError]).} =
  ## The addresses one dnsaddr record stands for, each of them still unresolved.

  let fromName = candidate.fromNameLookup()

  var expanded: seq[DialCandidate]
  for (address, addrPeerId) in await self.tryExpandDnsAddr(
    candidate.peerId, candidate.address, deadline
  ):
    expanded.add(
      DialCandidate(
        address: address,
        hostname: address.getHostname(),
        peerId: addrPeerId,
        fromName: fromName,
      )
    )

  expanded

proc resolveCandidate(
    self: Dialer, candidate: DialCandidate, deadline: Moment, skipBackoff: bool
): Future[seq[DialCandidate]] {.async: (raises: [CancelledError]).} =
  ## The wire addresses one name resolves to, minus the ones on backoff or with no transport.

  let resolved = await self.tryResolve(candidate.address, deadline)

  trace "Resolved address",
    expandedAddress = candidate.address,
    hostname = candidate.hostname,
    resolvedAddresses = resolved

  # The policy passes a name on sight, so the answer it stands for is checked here.
  let fromName = candidate.fromNameLookup()

  var candidates: seq[DialCandidate]
  for address in resolved:
    if self.transportFor(address).isNone():
      trace "Address skipped because no transport supports it",
        peerId = candidate.peerId, address
      continue

    if fromName and not self.peerStore.addressPolicy.accepts(address):
      trace "Resolved address skipped by the address policy",
        peerId = candidate.peerId, name = candidate.address, address
      continue

    if not skipBackoff and self.onBackoff(address, candidate.peerId):
      continue

    candidates.add(
      DialCandidate(
        address: address,
        hostname: candidate.hostname,
        peerId: candidate.peerId,
        fromName: fromName,
      )
    )

  candidates

proc directCandidates(
    self: Dialer, peerId: Opt[PeerId], addrs: seq[MultiAddress], skipBackoff: bool
): seq[DialCandidate] =
  ## The advertised addresses a transport can dial with no lookup, minus the ones on backoff.

  var candidates: seq[DialCandidate]
  for address in addrs:
    if address.containsDnsComponent():
      continue
    if self.transportFor(address).isNone():
      trace "Address skipped because no transport supports it", peerId, address
      continue
    if not skipBackoff and self.onBackoff(address, peerId):
      continue

    # `wstransport` sends this as the Host header, so a wire address needs it too.
    candidates.add(
      DialCandidate(address: address, hostname: address.getHostname(), peerId: peerId)
    )

  candidates

proc dnsCandidates(peerId: Opt[PeerId], addrs: seq[MultiAddress]): seq[DialCandidate] =
  ## The advertised addresses that need a lookup before anything can dial them.

  addrs.filterIt(it.containsDnsComponent()).mapIt(
    DialCandidate(address: it, peerId: peerId)
  )

proc dialInOrder(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    dir: Direction,
    deadline: Moment,
    forceDial: bool,
    reach: DialReach,
    bypassBackoff: bool,
    recordAddress: bool,
    ephemeral: bool,
): Future[Muxer] {.async: (raises: [CancelledError]).} =
  ## Resolve one address at a time and dial it right away, up to `MaxDialCandidates` dials.

  for rawAddress in addrs:
    if deadline.timeLeft().isZero():
      trace "Peer dial timed out", peerId, addresses = addrs
      return nil

    let advertised = DialCandidate(address: rawAddress, peerId: peerId)
    # Retain lookup results across awaits in the loop bodies.
    let expandedCandidates = await self.expandCandidate(advertised, deadline)
    for expanded in expandedCandidates:
      let resolvedCandidates =
        await self.resolveCandidate(expanded, deadline, forceDial or bypassBackoff)
      for candidate in resolvedCandidates:
        let mux = await self.dialAndUpgrade(
          candidate.peerId, candidate.hostname, candidate.address, dir, deadline,
          forceDial, reach, bypassBackoff, recordAddress, ephemeral,
        )
        if not isNil(mux):
          return mux

        if reach.attempted >= MaxDialCandidates:
          debug "Dial candidates truncated", peerId, limit = MaxDialCandidates
          return nil

proc dialRanked(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    dir: Direction,
    deadline: Moment,
    forceDial: bool,
    reach: DialReach,
    bypassBackoff: bool,
    recordAddress: bool,
    ephemeral: bool,
): DialAttempt =
  ## Dial the wire addresses at once and each name's addresses as it resolves, best rank first.

  let skipBackoff = forceDial or bypassBackoff
  let dial = RankedDial.new(
    deadline,
    attempt = proc(candidate: DialCandidate): DialAttempt =
      self.dialAndUpgrade(
        candidate.peerId, candidate.hostname, candidate.address, dir, deadline,
        forceDial, reach, bypassBackoff, recordAddress, ephemeral,
      ),
    expand = proc(candidate: DialCandidate): CandidateLookup =
      self.expandCandidate(candidate, deadline),
    resolve = proc(candidate: DialCandidate): CandidateLookup =
      self.resolveCandidate(candidate, deadline, skipBackoff),
  )
  dial.run(
    self.directCandidates(peerId, addrs, skipBackoff), dnsCandidates(peerId, addrs)
  )

proc tryDialAndUpgrade(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    dir: Direction,
    deadline: Moment,
    forceDial: bool,
    reach: DialReach,
    bypassBackoff = false,
    recordAddress = true,
    ephemeral = false,
): Future[LPResult[Muxer]] {.async: (raises: [CancelledError]).} =
  let dialAddrs = normalizedDialAddrs(peerId, addrs)
  trace "Peer dial started", peerId, addresses = dialAddrs

  var outcome = "cancelled"
  defer:
    debug "Peer address dial finished",
      peerId,
      addresses = dialAddrs,
      outcome,
      attempted = reach.attempted,
      succeeded = reach.succeeded,
      failed = reach.failed,
      cancelled = reach.cancelled

  # A QUIC hole punch ends only when it is cancelled.
  # In order, the first address of a coordinated dial would keep out all the others.
  let mux =
    if self.dialRanking or bypassBackoff:
      await self.dialRanked(
        peerId, dialAddrs, dir, deadline, forceDial, reach, bypassBackoff,
        recordAddress, ephemeral,
      )
    else:
      await self.dialInOrder(
        peerId, dialAddrs, dir, deadline, forceDial, reach, bypassBackoff,
        recordAddress, ephemeral,
      )
  if not mux.isNil:
    outcome = "connected"
    return ok(mux)

  outcome = if deadline.timeLeft().isZero(): "timedOut" else: "exhausted"
  err(outcome, DialerPeerDialCause)

proc dialAndUpgrade*(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    dir = Direction.Out,
    deadline = Moment.now() + self.dialTimeout,
    forceDial = false,
    reach = DialReach(),
    bypassBackoff = false,
    recordAddress = true,
    ephemeral = false,
): Future[Muxer] {.async: (raises: [CancelledError]).} =
  ## Dial the addresses, sharing one `deadline`. Nil when all of them fail.
  ## An `ephemeral` dial uses a socket that no other connection uses.
  (
    await self.tryDialAndUpgrade(
      peerId, addrs, dir, deadline, forceDial, reach, bypassBackoff, recordAddress,
      ephemeral,
    )
  ).valueOr:
    nil

proc tryReusingConnection(
    self: Dialer, peerId: PeerId, skipUpgrading = false
): Opt[Muxer] =
  let muxer = self.connManager.selectMuxer(peerId, skipUpgrading = skipUpgrading)
  if muxer.isNil:
    return Opt.none(Muxer)

  trace "Reusing existing connection", muxer, direction = $muxer.connection.dir
  Opt.some(muxer)

proc dropUser(self: Dialer, peerId: PeerId, dialLock: DialLock) {.raises: [].} =
  ## Drop the entry once nobody holds or waits for it, so the table stays bounded
  ## by the number of concurrent dials instead of by every peer ever dialed.
  dialLock.users.dec()
  if dialLock.users == 0 and self.dialLocks.getOrDefault(peerId) == dialLock:
    self.dialLocks.del(peerId)

proc releaseDialLock(self: Dialer, peerId: PeerId, dialLock: DialLock) {.raises: [].} =
  when compiles(dialLock.lock.release2()):
    dialLock.lock.release2()
  else:
    try:
      dialLock.lock.release()
    except AsyncLockError as e:
      raiseAssert "dial lock released without acquire: " & e.msg
  self.dropUser(peerId, dialLock)

proc acquireDialLock(
    self: Dialer, peerId: PeerId
): Future[DialLock] {.async: (raises: [CancelledError]).} =
  let dialLock = self.dialLocks.mgetOrPut(peerId, DialLock(lock: newAsyncLock()))
  dialLock.users.inc()
  try:
    await dialLock.lock.acquire()
  except CancelledError as e:
    # The lock is not ours: chronos leaves the waiter in the queue and skips it
    # on the next handover.
    self.dropUser(peerId, dialLock)
    raise e
  dialLock

proc finishUpgrade(
    self: Dialer, muxed: Muxer, dir: Direction, recordAddress = true
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  ## Store the muxer, learn who is on the other end, and announce the peer.
  # On a failure this stays true, so no other dial can select the closing muxer.
  muxed.upgrading = true
  var finished = false
  defer:
    if not finished:
      await muxed.close()

  (await self.connManager.storeMuxer(muxed, dialed = true)).isOkOr:
    return err(error, DialerStoreMuxerCause)

  try:
    # Its own budget, not the dial's leftovers: the connection stands at this
    # point, and a remote that never answers identify would otherwise hold the
    # peer's dial lock for as long as that connection lives.
    await self.peerStore.identify(muxed, dir, recordAddress).wait(self.dialTimeout)
  except AsyncTimeoutError, IdentityNoMatchError, IdentityInvalidMsgError,
      MultiStreamError, LPStreamError, MuxerError:
    return err(getCurrentExceptionMsg(), DialerIdentifyCause)

  # Publish the muxer before `Identified` handlers run so handlers dialing this
  # peer reuse it instead of blocking on `dialLock`.
  finished = true
  muxed.upgrading = false
  await self.connManager.triggerPeerEvents(
    muxed.connection.peerId, PeerEvent(kind: PeerEventKind.Identified, initiator: true)
  )
  ok()

proc dialNewConnection(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    forceDial: bool,
    dir: Direction,
    bypassBackoff: bool,
    recordAddress: bool,
): Future[LPResult[Muxer]] {.async: (raises: [CancelledError]).} =
  if addrs.len == 0:
    return err(DialerNoAddressesCause)

  self.dialBackoff.ifValue(backoff):
    if not (forceDial or bypassBackoff) and backoff.blocked(peerId):
      return err(DialerBackoffCause)

  let slot = self.connManager.getOutgoingSlot(forceDial).valueOr:
    return err(error, DialerOutgoingSlotCause)

  let
    dialAddrs = normalizedDialAddrs(peerId, addrs)
    reach = DialReach()
    dialing = self.dialAndUpgrade(
      peerId,
      dialAddrs,
      dir,
      Moment.now() + self.dialTimeout,
      forceDial,
      reach,
      bypassBackoff,
      recordAddress,
    )
  let muxed =
    try:
      await dialing
    except CancelledError as e:
      # The dial can end with a connection before the cancel gets to it.
      if dialing.completed() and not dialing.value().isNil():
        await noCancel dialing.value().close()
      slot.release()
      raise e
  if isNil(muxed): # None of the addresses connected
    slot.release()
    if reach.dialed:
      self.backoffToRecord(bypassBackoff).ifValue(backoff):
        backoff.recordFailure(peerId)
    return err(DialerNoLinkCause)

  slot.trackMuxer(muxed)
  (await self.finishUpgrade(muxed, dir, recordAddress)).isOkOr:
    trace "Outgoing connection upgrade failed",
      err = error, peerId = muxed.connection.peerId
    self.backoffToRecord(bypassBackoff).ifValue(backoff):
      backoff.recordFailure(peerId)
    return err(error)

  self.backoffToRecord(bypassBackoff).ifValue(backoff):
    backoff.recordSuccess(peerId)
  ok(muxed)

proc dialOrAwaitReady(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    forceDial: bool,
    reuseConnection: bool,
    dir: Direction,
    bypassBackoff: bool,
    recordAddress: bool,
): Future[LPResult[Muxer]] {.async: (raises: [CancelledError]).} =
  ## Dials a new connection, or reuses an upgrading incoming one once it finishes.
  if not reuseConnection or peerId.isNone or
      self.tryReusingConnection(peerId.get()).isNone:
    return await self.dialNewConnection(
      peerId, addrs, forceDial, dir, bypassBackoff, recordAddress
    )

  let
    targetPeer = peerId.get()
    ready = newAsyncEvent()
    onIdentified: PeerEventHandler = proc(
        identifiedPeer: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      if identifiedPeer == targetPeer and not event.initiator:
        ready.fire()
  self.connManager.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  let
    dialFut = self.dialNewConnection(
      peerId, addrs, forceDial, dir, bypassBackoff, recordAddress
    )
    readyWait = ready.wait()
  defer:
    self.connManager.removePeerEventHandler(onIdentified, PeerEventKind.Identified)
    readyWait.cancelSoon()

  try:
    discard await race(dialFut, readyWait)
  except CancelledError as exc:
    await noCancel dialFut.cancelAndWait()
    raise exc

  if not dialFut.finished():
    self.tryReusingConnection(targetPeer, skipUpgrading = true).ifValue(mux):
      await noCancel dialFut.cancelAndWait()
      if dialFut.completed() and dialFut.value().isOk():
        return dialFut.value()
      self.tryReusingConnection(targetPeer, skipUpgrading = true).ifValue(stillOpen):
        return ok(stillOpen)
      return err(DialerNoLinkCause)

  await dialFut

proc establishConnection(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    forceDial: bool,
    reuseConnection: bool,
    dir: Direction,
    bypassBackoff: bool,
    recordAddress: bool,
): Future[LPResult[Muxer]] {.async: (raises: [CancelledError]).} =
  ## Reuse a connection that finished its upgrade, or dial a new one.
  if reuseConnection:
    peerId.ifValue(peerId):
      self.tryReusingConnection(peerId, skipUpgrading = true).ifValue(mux):
        return ok(mux)

  let dialed = await self.dialOrAwaitReady(
    peerId, addrs, forceDial, reuseConnection, dir, bypassBackoff, recordAddress
  )

  # Fall back to an upgrading connection if dialing fails (e.g., no addrs or at limit).
  if dialed.isErr and reuseConnection:
    peerId.ifValue(peerId):
      self.tryReusingConnection(peerId).ifValue(mux):
        return ok(mux)
  dialed

proc internalConnect(
    self: Dialer,
    peerId: Opt[PeerId],
    addrs: seq[MultiAddress],
    forceDial: bool,
    reuseConnection = true,
    dir = Direction.Out,
    bypassBackoff = false,
    recordAddress = true,
): Future[LPResult[Muxer]] {.async: (raises: [CancelledError]).} =
  if peerId == self.localPeerId:
    return err(DialerDialSelfCause)

  # A dial without a peer id has no connection to reuse and no identity to
  # serialize on. Sharing one lock for all of them would make an unreachable
  # address block every other address dial.
  let pid = peerId.valueOr:
    return await self.establishConnection(
      peerId, addrs, forceDial, reuseConnection, dir, bypassBackoff, recordAddress
    )

  # Reuse before the lock, because a slow dial can hold the lock until its timeout.
  # Skip an upgrading connection, because its failure would end the stream of this dial.
  if reuseConnection and not forceDial:
    self.tryReusingConnection(pid, skipUpgrading = true).ifValue(mux):
      return ok(mux)

  # Ensure there's only one in-flight attempt per peer
  let dialLock = await self.acquireDialLock(pid)
  defer:
    self.releaseDialLock(pid, dialLock)

  await self.establishConnection(
    peerId, addrs, forceDial, reuseConnection, dir, bypassBackoff, recordAddress
  )

proc connect*(
    self: Dialer,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    forceDial: bool,
    reuseConnection: bool,
    dir: Direction,
    bypassBackoff: bool,
    recordAddress: bool,
) {.async: (raises: [DialFailedError, CancelledError]).} =
  ## Connects to a peer without the negotiation of a protocol.
  ## Without `recordAddress`, the peer store does not keep the address as verified.
  ## `LastSeenOutboundBook` also does not change.

  if self.connManager.connCount(peerId) > 0 and reuseConnection:
    return

  (
    await self.internalConnect(
      Opt.some(peerId),
      addrs,
      forceDial,
      reuseConnection,
      dir,
      bypassBackoff,
      recordAddress,
    )
  ).isOkOr:
    raise error.toException(
      DialFailedError, "failed connect: peer_id=" & $peerId & " addrs=" & $addrs
    )

method connect*(
    self: Dialer,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    forceDial = false,
    reuseConnection = true,
    dir = Direction.Out,
    bypassBackoff = false,
) {.async: (raises: [DialFailedError, CancelledError]).} =
  ## Connect remote peer without negotiating a protocol.
  # The base method has no `recordAddress`.
  # Only a coordinated dial bypasses the backoff, and its NAT mapping closes again.
  # Thus its address is no proof for a later dial.
  await self.connect(
    peerId,
    addrs,
    forceDial,
    reuseConnection,
    dir,
    bypassBackoff,
    recordAddress = not bypassBackoff,
  )

method connect*(
    self: Dialer, address: MultiAddress, allowUnknownPeerId = false
): Future[PeerId] {.async: (raises: [DialFailedError, CancelledError]).} =
  ## Connects to a peer and retrieve its PeerId

  parseFullAddress(address).toOpt().ifValue(fullAddress):
    let muxed = (
      await self.internalConnect(Opt.some(fullAddress[0]), @[fullAddress[1]], false)
    ).valueOr:
      raise error.toException(DialFailedError, "failed connect: address=" & $address)
    return muxed.connection.peerId

  if allowUnknownPeerId == false:
    raise newException(
      DialFailedError, "Address without PeerID and unknown peer id disabled in connect"
    )

  let muxed = (await self.internalConnect(Opt.none(PeerId), @[address], false)).valueOr:
    raise error.toException(DialFailedError, "failed connect: address=" & $address)
  return muxed.connection.peerId

proc negotiateStream*(
    self: Dialer, stream: Stream, protos: seq[ProtoCodec]
): Future[Stream] {.async: (raises: [CancelledError, LPError]).} =
  ## Negotiates one protocol from `protos` on an open stream.
  ##
  ## If the peer store indicates that the peer supports a requested protocol,
  ## returns before the peer acknowledges. If the peer then rejects the protocol,
  ## the first read raises LPStreamError. Because the caller may write immediately,
  ## rejection cannot fall back to another protocol.
  ##
  ## Raises DialFailedError if blocking negotiation selects no protocol, or
  ## if the selected protocol has no outgoing stream budget left.

  var
    negotiated = false
    selectedStream = stream
  defer:
    if not negotiated:
      await selectedStream.reset()

  trace "Protocol negotiation started", stream, protocols = protos
  let preferredProto =
    if self.peerStore.isNil:
      Opt.none(ProtoCodec)
    else:
      self.peerStore.firstSupportedProtocol(stream.peerId, protos)

  let selection = await MultistreamSelect.select(stream, protos, preferredProto)
  selectedStream = selection.stream
  let selectedProto = selection.protocol
  if not protos.contains(selectedProto):
    raise newException(
      DialFailedError,
      "Unable to select sub-protocol. None of the offered protocols were accepted: " &
        $protos,
    )

  self.ms.lookupProtocol(selectedProto).ifValue(protocol):
    if not protocol.reserveOutgoing(selectedStream.peerId):
      raise newException(
        DialFailedError,
        "Outbound stream budget exceeded for protocol: " & $selectedProto,
      )

    proc releaseOnClose() {.async: (raises: []).} =
      await noCancel selectedStream.join()
      protocol.releaseOutgoing(selectedStream.peerId)

    let fut = releaseOnClose()
    self.ongoingReleaseOnClose.add(fut)
    fut.addCallback proc(udata: pointer) =
      let idx = self.ongoingReleaseOnClose.find(fut)
      if idx >= 0:
        self.ongoingReleaseOnClose.del(idx)

  negotiated = true
  return selectedStream

proc negotiateStream*(
    self: Dialer, stream: Stream, protos: seq[string]
): Future[Stream] {.
    deprecated: "use seq[ProtoCodec] for protocol IDs",
    async: (raises: [CancelledError, LPError], raw: true)
.} =
  let codecs = toProtoCodecSeq(protos)
  self.negotiateStream(stream, codecs)

proc tryDial*(
    self: Dialer, peerId: PeerId, addrs: seq[MultiAddress]
): Future[Opt[MultiAddress]] {.async: (raises: [DialFailedError, CancelledError]).} =
  ## Create a protocol stream in order to check
  ## if a connection is possible.
  ## Doesn't use the Connection Manager to save it.
  ## Dials from a new socket, because the NAT of the peer can let in a dial from
  ## a socket that the peer already sends packets to.
  ## Returns the observed address when the probe succeeds.
  ##

  trace "Peer reachability probe started", peerId, addresses = addrs
  let mux = (
    await self.tryDialAndUpgrade(
      Opt.some(peerId),
      addrs,
      Direction.Out,
      Moment.now() + self.dialTimeout,
      forceDial = false,
      reach = DialReach(),
      ephemeral = true,
    )
  ).valueOr:
    raise error.toException(DialFailedError, "tryDial failed")
  await mux.close()
  mux.connection.observedAddr

method dial*(
    self: Dialer, peerId: PeerId, protos: seq[ProtoCodec]
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError]).} =
  ## create a protocol stream over an
  ## existing connection
  ##

  trace "Protocol stream establishment started", peerId, protocols = protos

  try:
    let stream = await self.connManager.getStream(peerId)
    if stream.isNil:
      raise newException(
        DialFailedError, "Couldn't get muxed stream in dial for peer_id: " & $peerId
      )
    return await self.negotiateStream(stream, protos)
  except CancelledError as exc:
    trace "Protocol stream establishment canceled",
      err = exc.msg, peerId, protocols = protos
    raise exc
  except CatchableError as exc:
    trace "Protocol stream establishment failed",
      err = exc.msg, peerId, protocols = protos
    raise newException(DialFailedError, "failed dial existing: " & exc.msg)

method dial*(
    self: Dialer,
    peerId: PeerId,
    addrs: seq[MultiAddress],
    protos: seq[ProtoCodec],
    forceDial = false,
): Future[Stream] {.async: (raises: [DialFailedError, CancelledError]).} =
  ## create a protocol stream and establish
  ## a connection if one doesn't exist already
  ##

  var conn: Muxer

  let dialAddrs = normalizedDialAddrs(Opt.some(peerId), addrs)

  try:
    trace "Peer dial started", peerId, addresses = dialAddrs
    conn = (await self.internalConnect(Opt.some(peerId), dialAddrs, forceDial)).valueOrRaise(
      DialFailedError
    )
    trace "Protocol stream opening started", peerId, protocols = protos, conn
    let stream = await self.connManager.getStream(conn)

    if isNil(stream):
      raise newException(
        DialFailedError,
        "Couldn't get muxed stream in new dial for remote_peer_id: " & $peerId,
      )

    return await self.negotiateStream(stream, protos)
  except CancelledError as exc:
    trace "Protocol stream establishment canceled",
      err = exc.msg, peerId, protocols = protos, conn
    raise exc
  except CatchableError as exc:
    debug "Protocol stream establishment failed",
      err = exc.msg, peerId, protocols = protos, addresses = dialAddrs, conn
    raise newException(
      DialFailedError,
      "failed new dial: peer_id=" & $peerId & " protos=" & $protos & " addrs=" &
        $dialAddrs & ": " & exc.msg,
      exc,
    )

method addTransport*(self: Dialer, t: Transport) {.raises: [].} =
  self.transports &= t

proc new*(
    T: type Dialer,
    localPeerId: PeerId,
    connManager: ConnManager,
    peerStore: PeerStore,
    transports: seq[Transport],
    ms: MultistreamSelect,
    nameResolver: NameResolver = nil,
    dialTimeout = DefaultDialerTimeout,
    dialRanking = false,
    dialBackoff = Opt.none(DialBackoffConfig),
): Dialer {.raises: [].} =
  var backoff = Opt.none(DialBackoff)
  dialBackoff.ifValue(backoffConfig):
    backoff = Opt.some(DialBackoff.new(backoffConfig))

  T(
    localPeerId: localPeerId,
    connManager: connManager,
    transports: transports,
    peerStore: peerStore,
    nameResolver: nameResolver,
    ms: ms,
    dialTimeout: dialTimeout,
    dialRanking: dialRanking,
    dialBackoff: backoff,
  )
