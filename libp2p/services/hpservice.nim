# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/[algorithm, tables, sequtils]

import chronos, chronicles

import ../switch, ../wire, ../peeraddrpolicy, ../peerstore, ../utils/future
import ../protocols/protocol
import ../protocols/rendezvous
import ../services/[autorelayservice, reachabilityobservers]
import ../protocols/connectivity/relay/relay
import ../protocols/connectivity/autonat/service
import ../protocols/connectivity/dcutr/[client, core, server]

export reachabilityobservers

logScope:
  topics = "libp2p hole-punching"

const
  RelayCloseGrace = 2.seconds
    ## Time for the data in flight on a relayed connection that a direct one replaced.
  RelayCloseTimeout = DefaultLimitDuration.seconds
    ## Longest wait for `shouldCloseRelay`. By default, a relay ends a connection then.
  RelayCloseCheckInterval = 100.milliseconds
  DisconnectGrace = 500.milliseconds
    ## Time for the `Disconnected` event of a peer, which comes after its streams end.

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

  UpgradeTask = Future[void].Raising([CancelledError])

  Upgrade = object
    role: HPUpgradeRole
    task: UpgradeTask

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
    addressPolicy: PeerAddressPolicy
    handshakeTimeout: Duration
    connectTimeout: Duration
    allowPrivateAddrs: bool
    shouldCloseRelay: CloseRelayCheck
    onUpgradeAttempt: UpgradeAttemptHandler
    relayCloseGrace: Duration
    relayCloseTimeout: Duration
    maxIncomingStreamsTotal: Opt[int]
    maxIncomingStreamsPerPeer: Opt[int]
    upgrades: Table[PeerId, Upgrade] ## The one upgrade that runs for each peer.
    upgradeTasks: seq[UpgradeTask]
      ## Also has the tasks that are cancelled but did not end, so that `stop` waits.

func streamLimit(count: int): Opt[int] =
  ## `setStreamLimits` refuses each stream when a limit is 0.
  if count > 0:
    Opt.some(count)
  else:
    Opt.none(int)

proc new*(
    T: typedesc[HPService],
    autonatService: AutonatService = nil,
    autoRelayService: AutoRelayService = nil,
    observers: ReachabilityObservers = nil,
    addressPolicy: PeerAddressPolicy = nil,
    handshakeTimeout = DcutrHandshakeTimeout,
    connectTimeout = DcutrConnectTimeout,
    allowPrivateAddrs = false,
    shouldCloseRelay: CloseRelayCheck = nil,
    onUpgradeAttempt: UpgradeAttemptHandler = nil,
    relayCloseGrace = RelayCloseGrace,
    maxIncomingStreamsTotal = 0,
    maxIncomingStreamsPerPeer = 0,
): T =
  ## If a probe is supplied, HP owns it and uses its observers. Otherwise, the
  ## caller owns the probe lifecycle and supplies its observers.
  ##
  ## With no probe and no observers, the service only does the upgrades. The caller
  ## then sets the `networkReachability` of the transports, which a TCP hole punch needs.
  ##
  ## - `addressPolicy` selects the addresses that this node dials or sends in a hole punch.
  ## - `handshakeTimeout` limits each step of the DCUtR handshake.
  ## - `connectTimeout` limits the direct dial, and also the dials of a hole punch. When
  ##   the peer has QUIC and TCP addresses, a hole punch dials TCP after at most half of it.
  ## - `allowPrivateAddrs` also permits addresses that are not public.
  ## - `shouldCloseRelay` can keep a replaced relayed connection open, for 120 s at most.
  ## - `onUpgradeAttempt` gets the outcome of each attempt that this node starts or
  ##   serves. An attempt has no outcome when a stop, a disconnect or an attempt of the
  ##   peer ends it. A hole punch that this node refuses is not an attempt.
  ## - `relayCloseGrace` is the time between an upgrade and the close of the relayed
  ##   connection, 2 s by default. The data in flight needs this time, and so does the
  ##   peer, which can get the direct connection later than this node.
  ## - `maxIncomingStreamsTotal` and `maxIncomingStreamsPerPeer` limit the hole punch
  ##   streams that peers can have open. With 0, there is no limit.
  doAssert autoRelayService.isNil() or not autonatService.isNil() or
    not observers.isNil(),
    "HPService needs either an owned AutoNAT probe or external observers to run AutoRelay"
  T(
    autoRelayService: autoRelayService,
    ownedProbe: autonatService,
    observers: observers,
    dcutrClient: DcutrClient.new(
      connectTimeout = connectTimeout,
      allowPrivateAddrs = allowPrivateAddrs,
      addressPolicy = addressPolicy,
      handshakeTimeout = handshakeTimeout,
    ),
    addressPolicy: addressPolicy,
    handshakeTimeout: handshakeTimeout,
    connectTimeout: connectTimeout,
    allowPrivateAddrs: allowPrivateAddrs,
    shouldCloseRelay: shouldCloseRelay,
    onUpgradeAttempt: onUpgradeAttempt,
    relayCloseGrace: relayCloseGrace,
    relayCloseTimeout: RelayCloseTimeout,
    maxIncomingStreamsTotal: streamLimit(maxIncomingStreamsTotal),
    maxIncomingStreamsPerPeer: streamLimit(maxIncomingStreamsPerPeer),
  )

proc directDialAddrs(
    self: HPService, switch: Switch, peerId: PeerId
): seq[MultiAddress] =
  ## Live public addresses, highest confidence first, so a verified address is dialed first.
  let book = switch.peerStore[AddressBook]
  let live = book[peerId]
  let addrs = book
    .entries(peerId)
    .filterIt(
      it.address in live and not it.address.isCircuitRelayMA() and
        (self.allowPrivateAddrs or it.address.isPublicMA())
    )
    .sortedByIt(-ord(it.confidence))
    .mapIt(it.address)
  self.addressPolicy.filterAddrs(addrs)

proc reportAttempt(
    self: HPService,
    peerId: PeerId,
    role: HPUpgradeRole,
    methodKind: HPUpgradeMethod,
    outcome: HPUpgradeOutcome,
) =
  debug "Direct connection upgrade attempt finished", peerId, role, methodKind, outcome
  if not self.onUpgradeAttempt.isNil():
    self.onUpgradeAttempt(peerId, role, methodKind, outcome)

proc reportPunch(
    self: HPService,
    peerId: PeerId,
    role: HPUpgradeRole,
    punched: Result[DcutrOutcome, ref DcutrError],
): Future[HPUpgradeOutcome] {.async: (raises: [CancelledError]).} =
  let outcome =
    if punched.isErr():
      debug "Hole punching failed during dcutr", err = punched.error.msg, peerId, role
      # When a disconnect is the cause, its event cancels this wait.
      await sleepAsync(DisconnectGrace)
      HPUpgradeOutcome.Failed
    elif punched.value == DcutrOutcome.Upgraded:
      HPUpgradeOutcome.Ok
    else:
      HPUpgradeOutcome.Skipped
  self.reportAttempt(peerId, role, HPUpgradeMethod.Punch, outcome)
  outcome

proc tryStartingDirectConn(
    self: HPService, switch: Switch, peerId: PeerId, connectTimeout: Duration
): Future[bool] {.async: (raises: [CancelledError]).} =
  ## Dials every live public address in one call; the dialer decides how many run at once.
  let addrs = self.directDialAddrs(switch, peerId)
  if addrs.len == 0:
    self.reportAttempt(
      peerId, HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Skipped
    )
    return false

  trace "Trying to create direct connection", peerId, addrs
  var connected = false
  try:
    await switch.connect(peerId, addrs, forceDial = false, reuseConnection = false).wait(
      connectTimeout
    )
    connected = true
  except DialFailedError as e:
    debug "Failed to create direct connection", err = e.msg, peerId, addrs
  except AsyncTimeoutError as e:
    debug "Direct connection timed out", err = e.msg, peerId, addrs

  # The peer can also connect to this node during the dial.
  connected = connected or switch.hasDirectConnection(peerId)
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
      switch.ownPunchTargets(self.allowPrivateAddrs, self.addressPolicy)
    except LPError as e:
      debug "No address for a hole punch", err = e.msg, peerId
      newSeq[MultiAddress]()
  let punched = await self.dcutrClient.tryStartSyncWithOutcome(switch, peerId, ownAddrs)
  let outcome = await self.reportPunch(peerId, HPUpgradeRole.Initiator, punched)
  outcome == HPUpgradeOutcome.Ok

proc closeRelayConns(
    self: HPService, switch: Switch, peerId: PeerId
) {.async: (raises: [CancelledError]).} =
  ## Closes the relayed connections to `peerId`, but only while a direct one is open.
  await sleepAsync(self.relayCloseGrace)
  let deadline = Moment.now() + self.relayCloseTimeout
  while switch.hasDirectConnection(peerId):
    let relayedConns = switch.connManager
      .getConnections(peerId)
      .valueOr(@[])
      .mapIt(it.connection)
      .filterIt(it.isRelayed() and not it.closed)
    if relayedConns.len == 0:
      return
    let mustClose = self.shouldCloseRelay.isNil() or deadline.timeLeft().isZero()
    let closable = relayedConns.filterIt(mustClose or self.shouldCloseRelay(it))
    if closable.len == 0:
      await sleepAsync(RelayCloseCheckInterval)
      continue
    # One at a time, because the direct connection can end during a close.
    debug "Closing relayed connection after direct upgrade", conn = closable[0]
    await closable[0].close()

proc upgrade(
    self: HPService, switch: Switch, peerId: PeerId
) {.async: (raises: [CancelledError]).} =
  ## Tries a direct dial and then a hole punch. The relayed connection stays when both fail.
  if not await self.tryStartingDirectConn(switch, peerId, self.connectTimeout):
    if not await self.tryHolePunching(switch, peerId):
      return
  await self.closeRelayConns(switch, peerId)

proc track(self: HPService, peerId: PeerId, role: HPUpgradeRole, task: UpgradeTask) =
  ## Makes `task` the upgrade of `peerId` until the task ends.
  self.upgradeTasks.trackFut(task)
  self.upgrades[peerId] = Upgrade(role: role, task: task)
  task.addCallback proc(udata: pointer) {.gcsafe, raises: [].} =
    if self.upgrades.getOrDefault(peerId).task == task:
      self.upgrades.del(peerId)

proc newConnectedPeerHandler(
    self: HPService, switch: Switch, peerId: PeerId, event: PeerEvent
) {.async: (raises: [CancelledError]).} =
  ## Starts an upgrade, and does not wait for it. The switch limits the time of this
  ## handler, and closes the relayed connection when the handler uses all of it.
  if peerId in self.upgrades or switch.hasDirectConnection(peerId):
    return
  # The peer that accepted the relayed connection starts the upgrade.
  let connections = switch.connManager.getConnections(peerId).valueOr(@[])
  if connections.anyIt(it.connection.transportDir == Direction.In):
    self.track(peerId, HPUpgradeRole.Initiator, self.upgrade(switch, peerId))

proc endUpgrade(self: HPService, switch: Switch, peerId: PeerId) =
  ## Ends the upgrade of a peer that has no connection. Its dials would connect the
  ## peer again after a disconnect.
  if peerId in switch.connManager:
    return
  var upgrade: Upgrade
  if self.upgrades.pop(peerId, upgrade):
    upgrade.task.cancelSoon()

proc serveHolePunch(
    self: HPService, switch: Switch, dcutr: Dcutr, stream: Stream
) {.async: (raises: [CancelledError]).} =
  ## Both peers can start an upgrade at the same time, and only one of them can work.
  ## The peer with the smaller peer ID continues, and the other one serves it.
  let
    peerId = stream.peerId
    running = self.upgrades.getOrDefault(peerId)
  if not running.task.isNil():
    if running.role == HPUpgradeRole.Receiver or switch.hasDirectConnection(peerId) or
        $switch.peerId < $peerId:
      trace "Refusing a hole punch, because another upgrade runs", peerId
      await stream.reset()
      return
    trace "Ending the upgrade of this node, because the peer has priority", peerId

  proc serveNext() {.async: (raises: [CancelledError]).} =
    # Until its end, the other upgrade can hold the dial lock of the peer.
    if not running.task.isNil():
      await noCancel running.task.cancelAndWait()
    let punched = await dcutr.tryServeSync(stream)
    if punched.isSome():
      discard await self.reportPunch(peerId, HPUpgradeRole.Receiver, punched.get())

  let served = serveNext()
  self.track(peerId, HPUpgradeRole.Receiver, served)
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
  let dcutr = Dcutr.new(
    switch,
    connectTimeout = self.connectTimeout,
    allowPrivateAddrs = self.allowPrivateAddrs,
    addressPolicy = self.addressPolicy,
    handshakeTimeout = self.handshakeTimeout,
  )
  dcutr.setStreamLimits(
    maxIncomingStreamsTotal = self.maxIncomingStreamsTotal,
    maxIncomingStreamsPerPeer = self.maxIncomingStreamsPerPeer,
  )
  dcutr.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    # `shutdown` stops the protocol first, and then waits only for the known tasks.
    if dcutr.started:
      await self.serveHolePunch(switch, dcutr, stream)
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
  if self.dcutr.isNil:
    return
  info "Stopping hole-punching service"

  switch.connManager.removePeerEventHandler(
    self.newConnectedPeerHandler, PeerEventKind.Identified
  )
  switch.connManager.removeConnEventHandler(
    self.disconnectHandler, ConnEventKind.Disconnected
  )
  await self.dcutr.stop()
  discard switch.unmount(self.dcutr)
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

  self.dcutr = nil
  self.newConnectedPeerHandler = nil
  self.disconnectHandler = nil
  self.onNewStatusHandler = nil

method stop*(self: HPService, switch: Switch) {.async: (raises: [CancelledError]).} =
  await noCancel self.shutdown(switch)
