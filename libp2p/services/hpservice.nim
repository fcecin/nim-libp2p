# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[algorithm, tables, sequtils]

import chronos, chronicles, metrics

import ../switch, ../peeraddrpolicy, ../peerstore, ../muxers/muxer, ../utils/future
import ../protocols/protocol
import ../services/[autorelayservice, reachabilityobservers]
import ../protocols/connectivity/relay/relay
import ../protocols/connectivity/autonat/service
import ../protocols/connectivity/dcutr/[client, core, server]

export reachabilityobservers, PeerAddressPolicy

logScope:
  topics = "libp2p hole-punching"

declarePublicCounter libp2p_dcutr_punch_attempts,
  "direct connection upgrade attempts over relayed connections",
  labels = ["role", "method"]
declarePublicCounter libp2p_dcutr_punch_results,
  "direct connection upgrade outcomes over relayed connections",
  labels = ["role", "method", "result"]

const
  DefaultMaxIncomingStreamsTotal* = 32
  DefaultMaxIncomingStreamsPerPeer* = 1
  DefaultPeerCooldown* = DcutrPeerCooldown
  RelayCloseGrace* = 2.seconds
    ## Time for the data in flight on a relayed connection that a direct one replaced.
  RelayCloseTimeout* = DefaultLimitDuration.seconds
    ## Longest wait for `shouldCloseRelay`. By default, a relay ends a connection then.
  RelayCloseCheckInterval = 100.milliseconds

type
  HPUpgradeRole* {.pure.} = enum
    ## The side of this node in an upgrade.
    Initiator ## This node dials the peer, or starts a hole punch with it.
    Receiver ## This node serves a hole punch that the peer started.

  HPUpgradeMethod* {.pure.} = enum
    ## How this node tries to replace a relayed connection with a direct one.
    Direct ## A dial to the known addresses of the peer.
    Punch ## A DCUtR hole punch.

  HPUpgradeOutcome* {.pure.} = enum
    Ok ## A direct connection to the peer is open.
    Skipped ## There was no address to dial.
    Failed

  CloseRelayCheck* = proc(conn: RawConn): bool {.gcsafe, raises: [].}
    ## Tells if a relayed connection can close, for example after its requests end.

  UpgradeAttemptHandler* = proc(
    peerId: PeerId,
    role: HPUpgradeRole,
    methodKind: HPUpgradeMethod,
    outcome: HPUpgradeOutcome,
  ) {.gcsafe, raises: [].}

  HPServiceConfig* = object
    ## The settings of the upgrades.
    ## The defaults are safe for a public node.
    addressPolicy*: PeerAddressPolicy
      ## Selects the addresses that this node dials or sends in a hole punch.
      ## The policy of the peer store also applies.
    handshakeTimeout*: Duration = DcutrHandshakeTimeout
      ## Limits each step of the DCUtR handshake.
    connectTimeout*: Duration = DcutrConnectTimeout
      ## Limits the direct dial, and also the dials of a hole punch.
      ## When the peer has QUIC and TCP addresses, TCP starts after half of it at most.
      ## With zero, there is no direct dial.
    allowPrivateAddrs*: bool = false
      ## Also permits addresses that are not public, but never a DNS name.
    shouldCloseRelay*: CloseRelayCheck
      ## Can keep a replaced relayed connection open, for `relayCloseTimeout` at most.
    onUpgradeAttempt*: UpgradeAttemptHandler
      ## Gets the outcome of each attempt that this node starts or serves.
      ## An attempt has no outcome when a stop or an attempt of the peer ends it.
      ## An attempt that a disconnect ends has no outcome, or the outcome `Failed`.
      ## `Failed` comes when the stream ends before the connection.
      ## A hole punch that this node refuses is not an attempt.
    relayCloseGrace*: Duration = RelayCloseGrace
      ## Time between an upgrade and the close of the relayed connection.
      ## The data in flight needs this time.
      ## The peer also needs it, because it can get the direct connection later.
    relayCloseTimeout*: Duration = RelayCloseTimeout
    maxIncomingStreamsTotal*: int = DefaultMaxIncomingStreamsTotal
      ## Limits the hole punch streams that all peers can have open.
      ## 0 is no limit.
    maxIncomingStreamsPerPeer*: int = DefaultMaxIncomingStreamsPerPeer
      ## Limits the hole punch streams that one peer can have open.
      ## 0 is no limit.
    peerCooldown*: Duration = DefaultPeerCooldown
      ## Time between two hole punches that this node serves for one peer.
      ## Zero disables it.

  UpgradeTask = Future[void].Raising([CancelledError])

  Upgrade = object
    id: uint64
    role: HPUpgradeRole
    task: UpgradeTask
    ending: bool ## The task is cancelled, but it did not end.

  HPService* = ref object of Service
    newConnectedPeerHandler: PeerEventHandler
    disconnectHandler: ConnEventHandler
    onNewStatusHandler: ReachabilityHandler
    autoRelayService: AutoRelayService
    observers: ReachabilityObservers
    subscribedObservers: ReachabilityObservers
    ownedProbe: AutonatService
    dcutr: Dcutr
    dcutrClient: DcutrClient
    config: HPServiceConfig
    nextUpgradeId: uint64
    upgrades: Table[PeerId, Upgrade] ## The one upgrade that runs for each peer.
    upgradeTasks: seq[UpgradeTask]
      ## Also has the tasks that are cancelled but did not end, so that `stop` waits.

func streamLimit(count: int): Opt[int] =
  ## `setStreamLimits` refuses each stream when a limit is 0.
  if count > 0:
    Opt.some(count)
  else:
    Opt.none(int)

func punchConnectTimeout(config: HPServiceConfig): Duration =
  ## Zero `connectTimeout` disables the direct dial, but hole punches still need a timeout.
  if config.connectTimeout > ZeroDuration:
    config.connectTimeout
  else:
    DcutrConnectTimeout

proc new*(
    T: typedesc[HPService],
    autonatService: AutonatService = nil,
    autoRelayService: AutoRelayService = nil,
    observers: ReachabilityObservers = nil,
    config = HPServiceConfig(),
): T =
  ## If a probe is supplied, HP owns it and uses its observers. Otherwise, the
  ## caller owns the probe lifecycle and supplies its observers.
  ##
  ## With no probe and no observers, the service only does the upgrades. The caller
  ## then sets the `networkReachability` of the transports, which a TCP hole punch needs.
  doAssert autoRelayService.isNil() or not autonatService.isNil() or
    not observers.isNil(),
    "HPService needs either an owned AutoNAT probe or external observers to run AutoRelay"
  T(
    autoRelayService: autoRelayService,
    ownedProbe: autonatService,
    observers: observers,
    dcutrClient: DcutrClient.new(
      connectTimeout = config.punchConnectTimeout(),
      allowPrivateAddrs = config.allowPrivateAddrs,
      addressPolicy = config.addressPolicy,
      handshakeTimeout = config.handshakeTimeout,
    ),
    config: config,
  )

proc directDialAddrs(
    self: HPService, switch: Switch, peerId: PeerId
): seq[MultiAddress] =
  ## Live IP addresses, highest confidence first, so a verified address is dialed first.
  let book = switch.peerStore[AddressBook]
  let live = book[peerId]
  let addrs = book
    .entries(peerId)
    .filterIt(
      it.address in live and
        it.address.isDialablePunchAddr(self.config.allowPrivateAddrs)
    )
    .sortedByIt(-ord(it.confidence))
    .mapIt(it.address)
  switch.peerStore.addressPolicy.filterAddrs(
    self.config.addressPolicy.filterAddrs(addrs)
  )

func metricLabel(role: HPUpgradeRole): string =
  case role
  of HPUpgradeRole.Initiator: "initiator"
  of HPUpgradeRole.Receiver: "receiver"

func metricLabel(methodKind: HPUpgradeMethod): string =
  case methodKind
  of HPUpgradeMethod.Direct: "direct"
  of HPUpgradeMethod.Punch: "dcutr"

func metricLabel(outcome: HPUpgradeOutcome): string =
  case outcome
  of HPUpgradeOutcome.Ok: "ok"
  of HPUpgradeOutcome.Skipped: "skipped"
  of HPUpgradeOutcome.Failed: "failed"

proc reportAttempt(
    self: HPService,
    peerId: PeerId,
    role: HPUpgradeRole,
    methodKind: HPUpgradeMethod,
    outcome: HPUpgradeOutcome,
) =
  debug "Direct connection upgrade attempt finished", peerId, role, methodKind, outcome
  # Without an address there is no dial, so the metrics do not count it.
  if methodKind != HPUpgradeMethod.Direct or outcome != HPUpgradeOutcome.Skipped:
    libp2p_dcutr_punch_attempts.inc(
      labelValues = [role.metricLabel(), methodKind.metricLabel()]
    )
    libp2p_dcutr_punch_results.inc(
      labelValues =
        [role.metricLabel(), methodKind.metricLabel(), outcome.metricLabel()]
    )
  if not self.config.onUpgradeAttempt.isNil():
    self.config.onUpgradeAttempt(peerId, role, methodKind, outcome)

proc isConnected(switch: Switch, peerId: PeerId): bool =
  ## False also when the last connection ends, but its event did not come yet.
  switch.connManager.getConnections(peerId).valueOr(@[]).anyIt(not it.connection.closed)

proc reportPunch(
    self: HPService,
    switch: Switch,
    peerId: PeerId,
    role: HPUpgradeRole,
    punched: Result[DcutrOutcome, ref DcutrError],
): HPUpgradeOutcome =
  ## Reports the outcome, but not when a disconnect ended the hole punch.
  if punched.isErr():
    debug "Hole punching failed during dcutr", err = punched.error.msg, peerId, role
  let outcome =
    if punched.isErr():
      HPUpgradeOutcome.Failed
    elif punched.value == DcutrOutcome.Upgraded:
      HPUpgradeOutcome.Ok
    else:
      HPUpgradeOutcome.Skipped
  if outcome != HPUpgradeOutcome.Failed or switch.isConnected(peerId):
    self.reportAttempt(peerId, role, HPUpgradeMethod.Punch, outcome)
  outcome

proc tryStartingDirectConn(
    self: HPService, switch: Switch, peerId: PeerId, connectTimeout: Duration
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## Dials every live public address in one call; the dialer decides how many run at once.
  if connectTimeout <= ZeroDuration:
    return false
  let addrs = self.directDialAddrs(switch, peerId)
  if addrs.len == 0:
    self.reportAttempt(
      peerId, HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Skipped
    )
    return false

  trace "Trying to create direct connection", peerId, addrs
  # The relayed connection can use all of the connection limit of the peer.
  # When another expectation is open, this one fails, and the dial works without it.
  let expectedOut = switch.connManager.expectConnection(peerId, Direction.Out)
  defer:
    await noCancel expectedOut.cancelAndWait()
  let dialing =
    switch.connect(peerId, addrs, forceDial = false, reuseConnection = false)
  try:
    await dialing.wait(connectTimeout)
  except DialFailedError as e:
    debug "Failed to create direct connection", err = e.msg, peerId, addrs
  except AsyncTimeoutError as e:
    debug "Direct connection timed out", err = e.msg, peerId, addrs
  finally:
    await noCancel dialing.cancelAndWait()

  # The peer can also connect to this node during the dial.
  let connected = dialing.completed() or switch.hasDirectConnection(peerId)
  self.reportAttempt(
    peerId,
    HPUpgradeRole.Initiator,
    HPUpgradeMethod.Direct,
    if connected: HPUpgradeOutcome.Ok else: HPUpgradeOutcome.Failed,
  )
  connected

proc tryHolePunching(
    self: HPService, switch: Switch, peerId: PeerId
): Future[bool] {.async: (raises: [CancelledError]).} =
  let ownAddrs =
    try:
      switch.ownPunchTargets(self.config.allowPrivateAddrs, self.config.addressPolicy)
    except LPError as e:
      debug "No address for a hole punch", err = e.msg, peerId
      newSeq[MultiAddress]()
  let punched = await self.dcutrClient.tryStartSyncWithOutcome(switch, peerId, ownAddrs)
  self.reportPunch(switch, peerId, HPUpgradeRole.Initiator, punched) ==
    HPUpgradeOutcome.Ok

proc hasReadyDirectConnection(switch: Switch, peerId: PeerId): bool =
  ## True when an open direct connection to `peerId` is no longer upgrading.
  switch.connManager.getConnections(peerId).valueOr(@[]).anyIt(
    not it.connection.closed and not it.connection.isRelayed() and not it.upgrading
  )

proc waitReadyDirectConnection(
    switch: Switch, peerId: PeerId, deadline: Moment
) {.async: (raises: [CancelledError]).} =
  ## Waits until a direct connection to `peerId` finishes Identify, drops, or times out.
  if switch.hasReadyDirectConnection(peerId) or not switch.hasDirectConnection(peerId):
    return
  let changed = newAsyncEvent()
  proc onIdentified(
      other: PeerId, event: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    if other == peerId:
      changed.fire()

  proc onDisconnected(
      other: PeerId, event: ConnEvent
  ) {.async: (raises: [CancelledError]).} =
    if other == peerId:
      changed.fire()

  switch.connManager.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  switch.connManager.addConnEventHandler(onDisconnected, ConnEventKind.Disconnected)
  defer:
    switch.connManager.removePeerEventHandler(onIdentified, PeerEventKind.Identified)
    switch.connManager.removeConnEventHandler(
      onDisconnected, ConnEventKind.Disconnected
    )
  while true:
    changed.clear()
    let remaining = deadline.timeLeft()
    if remaining.isZero() or switch.hasReadyDirectConnection(peerId) or
        not switch.hasDirectConnection(peerId):
      return
    discard await changed.wait().withTimeout(remaining)

proc closeRelayConns(
    self: HPService, switch: Switch, peerId: PeerId
) {.async: (raises: [CancelledError]).} =
  ## Closes the relayed connections to `peerId`, but only while a direct one is open.
  # Keep the relayed connection open for the configured grace window.
  await sleepAsync(self.config.relayCloseGrace) #nolint
  let deadline = Moment.now() + self.config.relayCloseTimeout
  while switch.hasDirectConnection(peerId):
    let relayed = switch.connManager.getConnections(peerId).valueOr(@[]).filterIt(
        it.connection.isRelayed() and not it.connection.closed
      )
    if relayed.len == 0:
      return
    if not deadline.timeLeft().isZero() and not switch.hasReadyDirectConnection(peerId):
      await switch.waitReadyDirectConnection(peerId, deadline)
      continue
    let mustClose = self.config.shouldCloseRelay.isNil() or deadline.timeLeft().isZero()
    let closable =
      relayed.filterIt(mustClose or self.config.shouldCloseRelay(it.connection))
    if closable.len == 0:
      # Re-evaluate the caller's synchronous shouldCloseRelay predicate periodically.
      await sleepAsync(RelayCloseCheckInterval) #nolint
      continue
    # One at a time, because the direct connection can end during a close.
    debug "Closing relayed connection after direct upgrade",
      conn = closable[0].connection
    await closable[0].close()

proc waitEnd(running: Upgrade) {.async: (raises: [CancelledError]).} =
  ## Cancels an upgrade and waits for its end.
  ## Until then, it can hold the dial lock and the expected connections of the peer.
  if not running.task.isNil():
    await noCancel running.task.cancelAndWait()

proc isAborted(self: HPService, switch: Switch, peerId: PeerId, id: uint64): bool =
  ## True when the service stopped, the peer disconnected, or this upgrade was superseded.
  if self.dcutr.isNil or not self.dcutr.started or not switch.isConnected(peerId):
    return true
  let current = self.upgrades.getOrDefault(peerId)
  current.id != id or current.ending

proc reserveUpgrade(self: HPService, peerId: PeerId, role: HPUpgradeRole): uint64 =
  ## Reserves the peer slot before launching the task so synchronous checks see its id.
  inc self.nextUpgradeId
  let id = self.nextUpgradeId
  self.upgrades[peerId] = Upgrade(id: id, role: role)
  id

proc bindUpgrade(self: HPService, peerId: PeerId, id: uint64, task: UpgradeTask) =
  ## Attaches `task` to its reserved upgrade slot and clears it when `task` ends.
  if task.finished():
    if self.upgrades.getOrDefault(peerId).id == id:
      self.upgrades.del(peerId)
    return
  self.upgradeTasks.trackFut(task)
  if self.upgrades.getOrDefault(peerId).id == id:
    var current = self.upgrades.getOrDefault(peerId)
    current.task = task
    self.upgrades[peerId] = current
    if current.ending:
      task.cancelSoon()
  task.addCallback proc(udata: pointer) {.gcsafe, raises: [].} =
    if self.upgrades.getOrDefault(peerId).id == id:
      self.upgrades.del(peerId)

proc upgrade(
    self: HPService, switch: Switch, peerId: PeerId, id: uint64, previous: Upgrade
) {.async: (raises: [CancelledError]).} =
  ## Tries a direct dial and then a hole punch. The relayed connection stays when both fail.
  if not previous.task.isNil():
    await previous.waitEnd()
    # A cancel during `noCancel cancelAndWait` can resume before Chronos checktick.
    if self.isAborted(switch, peerId, id):
      return
  if not await self.tryStartingDirectConn(switch, peerId, self.config.connectTimeout):
    if not await self.tryHolePunching(switch, peerId):
      return
  await self.closeRelayConns(switch, peerId)

proc newConnectedPeerHandler(
    self: HPService, switch: Switch, peerId: PeerId, event: PeerEvent
) {.async: (raises: [CancelledError]).} =
  ## Starts an upgrade, and does not wait for it. The switch limits the time of this
  ## handler, and closes the relayed connection when the handler uses all of it.
  let running = self.upgrades.getOrDefault(peerId)
  if switch.hasDirectConnection(peerId) or (running.id != 0 and not running.ending):
    return
  # The peer that accepted the relayed connection starts the upgrade.
  let connections = switch.connManager.getConnections(peerId).valueOr(@[])
  if connections.anyIt(it.connection.transportDir == Direction.In):
    let id = self.reserveUpgrade(peerId, HPUpgradeRole.Initiator)
    self.bindUpgrade(peerId, id, self.upgrade(switch, peerId, id, running))

proc endUpgrade(self: HPService, switch: Switch, peerId: PeerId) =
  ## Ends the upgrade of a peer that has no connection. Its dials would connect the
  ## peer again after a disconnect.
  if peerId in switch.connManager:
    return
  # The entry stays until the task ends, so that the next upgrade waits for that end.
  var running = self.upgrades.getOrDefault(peerId)
  if running.id != 0:
    running.ending = true
    self.upgrades[peerId] = running
    if not running.task.isNil():
      running.task.cancelSoon()

proc serveHolePunch(
    self: HPService, switch: Switch, dcutr: Dcutr, stream: Stream
) {.async: (raises: [CancelledError]).} =
  ## Both peers can start an upgrade at the same time, and only one of them can work.
  ## The peer with the smaller peer ID continues, and the other one serves it.
  let
    peerId = stream.peerId
    running = self.upgrades.getOrDefault(peerId)
  if running.id != 0 and not running.ending:
    if running.role == HPUpgradeRole.Receiver or switch.hasDirectConnection(peerId) or
        dcutr.isCoolingDown(peerId) or $switch.peerId < $peerId:
      trace "Refusing a hole punch, because another upgrade runs", peerId
      await stream.reset()
      return
    trace "Ending the upgrade of this node, because the peer has priority", peerId

  let id = self.reserveUpgrade(peerId, HPUpgradeRole.Receiver)

  proc serveNext() {.async: (raises: [CancelledError]).} =
    if not running.task.isNil():
      await running.waitEnd()
      # A cancel during `noCancel cancelAndWait` can resume before Chronos checktick.
      if not dcutr.started or self.isAborted(switch, peerId, id):
        await noCancel stream.reset()
        return
    let punched = (await dcutr.tryServeSync(stream)).valueOr:
      return
    let outcome = self.reportPunch(switch, peerId, HPUpgradeRole.Receiver, punched)
    # A separate task, because the close of a connection waits for its stream handlers.
    if outcome == HPUpgradeOutcome.Ok and dcutr.started:
      let closeId = self.reserveUpgrade(peerId, HPUpgradeRole.Receiver)
      self.bindUpgrade(peerId, closeId, self.closeRelayConns(switch, peerId))

  let served = serveNext()
  self.bindUpgrade(peerId, id, served)
  await served

proc reachabilityObservers*(self: HPService): ReachabilityObservers =
  ## Nil when the service has no probe and no observers.
  if not self.ownedProbe.isNil():
    return self.ownedProbe.reachabilityObservers
  return self.observers

proc configure(self: HPService, switch: Switch) =
  self.newConnectedPeerHandler = proc(
      peerId: PeerId, event: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    await newConnectedPeerHandler(self, switch, peerId, event)

  # `Left` does not come for a peer that disconnects before its `Joined` event.
  self.disconnectHandler = proc(
      peerId: PeerId, event: ConnEvent
  ) {.async: (raises: [CancelledError]).} =
    self.endUpgrade(switch, peerId)

  self.onNewStatusHandler = proc(
      networkReachability: NetworkReachability,
      confidence: Opt[float],
      dialBackAddr: Opt[MultiAddress],
  ) {.async: (raises: [CancelledError]).} =
    for t in switch.transports:
      t.networkReachability = networkReachability

    if self.autoRelayService.isNil():
      return
    if networkReachability != NetworkReachability.Reachable:
      try:
        await self.autoRelayService.start(switch)
      except LPError as e:
        error "Unable to start auto-relay service", err = e.msg
    elif networkReachability == NetworkReachability.Reachable:
      await self.autoRelayService.stop(switch)

proc shutdown(self: HPService, switch: Switch) {.async: (raises: [CancelledError]).}

method start*(
    self: HPService, switch: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  if not self.dcutr.isNil:
    return
  proc serveStream(dcutr: Dcutr, stream: Stream) {.async: (raises: [CancelledError]).} =
    # `shutdown` stops the protocol first, and then waits only for the known tasks.
    if dcutr.started:
      await self.serveHolePunch(switch, dcutr, stream)

  let dcutr = Dcutr.new(
    switch,
    connectTimeout = self.config.punchConnectTimeout(),
    allowPrivateAddrs = self.config.allowPrivateAddrs,
    addressPolicy = self.config.addressPolicy,
    handshakeTimeout = self.config.handshakeTimeout,
    peerCooldown = self.config.peerCooldown,
    onStream = serveStream,
  )
  dcutr.setStreamLimits(
    maxIncomingStreamsTotal = streamLimit(self.config.maxIncomingStreamsTotal),
    maxIncomingStreamsPerPeer = streamLimit(self.config.maxIncomingStreamsPerPeer),
  )
  await dcutr.start()
  self.dcutr = dcutr

  try:
    switch.tryMount(dcutr).onErrorRaise(LPError)
    self.configure(switch)
    switch.connManager.addPeerEventHandler(
      self.newConnectedPeerHandler, PeerEventKind.Identified
    )
    switch.connManager.addConnEventHandler(
      self.disconnectHandler, ConnEventKind.Disconnected
    )

    self.subscribedObservers = self.reachabilityObservers()
    if not self.subscribedObservers.isNil():
      discard self.subscribedObservers.add(self.onNewStatusHandler)
      await self.onNewStatusHandler(
        self.subscribedObservers.lastReachability(),
        Opt.none(float),
        Opt.none(MultiAddress),
      )
    if not self.ownedProbe.isNil():
      await self.ownedProbe.start(switch)
  except CancelledError as e:
    await noCancel self.shutdown(switch)
    raise e
  except LPError as e:
    await noCancel self.shutdown(switch)
    raise e
  info "Hole-punching service started"

proc shutdown(self: HPService, switch: Switch) {.async: (raises: [CancelledError]).} =
  let dcutr = self.dcutr
  if dcutr.isNil:
    return
  # A second call during this one has nothing to stop.
  self.dcutr = nil
  info "Stopping hole-punching service"

  switch.connManager.removePeerEventHandler(
    self.newConnectedPeerHandler, PeerEventKind.Identified
  )
  switch.connManager.removeConnEventHandler(
    self.disconnectHandler, ConnEventKind.Disconnected
  )
  await dcutr.stop()
  discard switch.unmount(dcutr)
  # No event and no stream can start an upgrade now, so none stays after this wait.
  await self.upgradeTasks.cancelAndWait()
  self.upgradeTasks.setLen(0)
  self.upgrades.clear()

  if not self.subscribedObservers.isNil():
    discard self.subscribedObservers.remove(self.onNewStatusHandler)
    self.subscribedObservers = nil
  if not self.ownedProbe.isNil():
    await self.ownedProbe.stop(switch)
  if not self.autoRelayService.isNil():
    await self.autoRelayService.stop(switch)
  if not self.reachabilityObservers().isNil():
    let reachability =
      if self.ownedProbe.isNil():
        self.observers.lastReachability()
      else:
        NetworkReachability.Unknown
    for t in switch.transports:
      t.networkReachability = reachability

  self.newConnectedPeerHandler = nil
  self.disconnectHandler = nil
  self.onNewStatusHandler = nil

method stop*(self: HPService, switch: Switch) {.async: (raises: [CancelledError]).} =
  await noCancel self.shutdown(switch)
