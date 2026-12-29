# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

{.push raises: [].}

import std/[algorithm, importutils, sequtils, sets, tables]
import chronos, metrics, results
import
  ../../../libp2p/[
    address_manager,
    builders,
    connmanager,
    crypto/crypto,
    switch,
    wire,
    services/autorelayservice,
  ]
import ../../../libp2p/services/hpservice {.all.}
import ../../../libp2p/protocols/connectivity/relay/[relay, client, rconn]
import ../../../libp2p/protocols/connectivity/dcutr/client as dcutr_client
import ../../../libp2p/protocols/connectivity/dcutr/[core, server]
import ../../../libp2p/protocols/connectivity/autonat/[service]
import ../../../libp2p/nameresolving/[nameresolver, mockresolver]
import ../../stubs/[autonatclientstub, dcutrstub, switchstub]
import
  ../../tools/[
    bufferstream, unittest, futures, resolver, crypto, switch_builder, multiaddress,
    metrics_utils,
  ]

proc createSwitch(
    r: Relay = nil, nameResolver: NameResolver = nil
): Switch {.raises: [LPError].} =
  return makeStandardSwitchBuilder(TcpAutoAddress)
    .withAutonat()
    .withMaxConnsPerPeer(2)
    # HP needs relay + direct to coexist briefly during upgrade
    .withCircuitRelay(r)
    .withNameResolver(nameResolver)
    .build()

proc startHpSwitch(switch: Switch, service: HPService) {.async.} =
  await switch.start()
  await service.start(switch)

proc stopHpSwitch(switch: Switch, service: HPService) {.async.} =
  try:
    await service.stop(switch)
  finally:
    await switch.stop()

proc simulateObserverCleanup(service: HPService) =
  privateAccess(HPService)
  discard service.subscribedObservers.remove(service.onNewStatusHandler)
  service.subscribedObservers = nil

type FailingProbe = ref object of AutonatService
  fail: bool
  starts, stops: int

method start(
    self: FailingProbe, switch: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  inc self.starts
  if self.fail:
    raise newException(LPError, "probe failed")

method stop(self: FailingProbe, switch: Switch) {.async: (raises: [CancelledError]).} =
  inc self.stops

privateAccess(HPService)

type AttemptLog = ref object
  attempts: seq[(HPUpgradeRole, HPUpgradeMethod, HPUpgradeOutcome)]
  peers: HashSet[PeerId]
  lastEnd: Moment
  changed: AsyncEvent

proc record(log: AttemptLog): UpgradeAttemptHandler =
  if log.changed.isNil():
    log.changed = newAsyncEvent()
  proc(
      peerId: PeerId,
      role: HPUpgradeRole,
      methodKind: HPUpgradeMethod,
      outcome: HPUpgradeOutcome,
  ) =
    log.attempts.add((role, methodKind, outcome))
    log.peers.incl(peerId)
    log.lastEnd = Moment.now()
    log.changed.fire()

proc waitAttempts(log: AttemptLog, count: int) {.async.} =
  while log.attempts.len < count:
    log.changed.clear()
    await log.changed.wait()

proc startUpgrade(net: RelayNetwork, hp: HPService) {.async.} =
  ## Starts `hp` on `net.private`, and gives it a relayed peer to upgrade.
  hp.config.relayCloseGrace = ZeroDuration
  await hp.start(net.private)
  let identified = newAsyncEvent()
  proc onIdentified(
      peerId: PeerId, event: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    if peerId == net.public.peerId:
      identified.fire()

  net.private.connManager.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  defer:
    net.private.connManager.removePeerEventHandler(
      onIdentified, PeerEventKind.Identified
    )
  await net.connectOverRelay()
  await identified.wait()

proc stop(net: RelayNetwork, hp: HPService) {.async.} =
  await allFutures(hp.stop(net.private), hp.stop(net.public))
  await net.stop()

proc waitUpgrades(hp: HPService) {.async.} =
  ## Waits until all tracked upgrade and relay-close tasks of `hp` finish.
  while hp.upgradeTasks.anyIt(not it.finished()):
    await allFutures(hp.upgradeTasks)

proc yieldTurn(): Future[void] =
  let fut = newFuture[void]("yieldTurn")
  callSoon(
    proc(udata: pointer) {.gcsafe.} =
      fut.complete()
  )
  fut

proc refusesPunch(hp: HPService, peerId: PeerId): Future[bool] {.async.} =
  ## A handler that accepts this silent stream would wait for `peerId` to write.
  let stream = RelayConnection.new(TestBufferStream.new(), 0, 0)
  stream.peerId = peerId
  let served = hp.dcutr.handler(stream, DcutrCodec)
  defer:
    await allFutures(served.cancelAndWait(), stream.close())
  served.finished() and stream.wasResetLocally()

proc orderedKeys(): seq[PrivateKey] =
  ## Return two keys in ascending order of peer ID.
  newSeqWith(2, PrivateKey.random()).sortedByIt($PeerId.init(it).get())

suite "Hole Punching":
  teardown:
    checkTrackers()

  asyncTest "failed probe start rolls back and can be retried":
    let
      relayClient = RelayClient.new()
      node = createSwitch(relayClient)
      relay = AutoRelayService.new(1, relayClient, nil, rng())
      probe =
        FailingProbe(fail: true, reachabilityObservers: ReachabilityObservers.new())
      hp = HPService.new(probe, relay)

    await node.start()
    defer:
      await node.stop()
    expect LPError:
      await hp.start(node)
    check:
      probe.stops == 1
      probe.reachabilityObservers.len == 0
    probe.fail = false
    await hp.start(node)
    check:
      probe.starts == 2
      probe.reachabilityObservers.len == 1
    await hp.stop(node)
    check probe.stops == 2

  test "HPService shares the observers of its AutonatService":
    # HPService produces no reachability of its own, so it hands out the
    # observers of the AutoNAT v1 service that it drives.
    # A nil client and a nil AutoRelayService are safe because this test only
    # constructs the services and reads their shared observer collection.
    let autonatService = AutonatService.new(nil, rng())
    let hpService = HPService.new(autonatService, nil)

    check hpService.reachabilityObservers == autonatService.reachabilityObservers

  asyncTest "stopping HPService preserves external reachability":
    let
      relayClient = RelayClient.new()
      node = createSwitch(relayClient)
      observers = ReachabilityObservers.new()
      relay = AutoRelayService.new(1, relayClient, nil, rng())
      hp = HPService.new(nil, relay, observers)

    await node.start()
    defer:
      await node.stop()
    for reachability in [
      NetworkReachability.NotReachable, NetworkReachability.Reachable
    ]:
      await hp.start(node)
      await observers.notify(reachability, Opt.none(float))
      check node.transports.allIt(it.networkReachability == reachability)
      await hp.stop(node)
      check:
        observers.len == 0
        node.transports.allIt(it.networkReachability == reachability)

  asyncTest "tryStartingDirectConn filters and ranks the dials":
    type DirectCase = object
      name: string
      book: seq[MultiAddress]
      verified: seq[MultiAddress]
      silent: seq[MultiAddress]
      dialed: seq[MultiAddress]
      expected: bool

    let
      dcutrClient = DcutrClient.new(connectTimeout = 100.milliseconds)
      peerId = PeerId.random()
      nonPublic = @[
        ma("/ip4/8.8.4.4/tcp/4001/p2p-circuit"),
        ma("/ip4/192.168.1.5/tcp/4001"),
        ma("/ip4/127.0.0.1/tcp/4001"),
        ma("/ip4/0.0.0.0/tcp/4001"),
        ma("/ip4/8.8.4.4/tcp/0"),
        ma("/ip4/224.0.0.1/tcp/4001"),
        ma("/dns4/example.com/tcp/4001"),
      ]
      public = toSeq(1 .. 50).mapIt(ma("/ip4/8.8.8." & $it & "/tcp/4001"))
      cases = @[
        DirectCase(
          name: "every public addr is dialed in one call when all fail",
          book: nonPublic & public,
          dialed: public,
          expected: false,
        ),
        DirectCase(
          name: "a verified addr is dialed first",
          book: public,
          verified: public[^1 .. ^1],
          dialed: public[^1 .. ^1] & public[0 ..< ^1],
          expected: false,
        ),
        DirectCase(
          name: "success returns true",
          book: nonPublic & public[0 .. 1],
          dialed: public[0 .. 1],
          expected: true,
        ),
        DirectCase(
          name: "only silent addrs time out",
          book: public[0 .. 1],
          silent: public[0 .. 1],
          dialed: public[0 .. 1],
          expected: false,
        ),
        DirectCase(
          name: "no public addr makes no connect call",
          book: nonPublic,
          dialed: @[],
          expected: false,
        ),
      ]

    let switch = SwitchStub.new(createSwitch())
    var
      calls: seq[seq[MultiAddress]]
      forcedOrReused: seq[bool]
      fails = false
      silent: seq[MultiAddress]

    proc recordConnect(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      calls.add(addrs)
      forcedOrReused.add(forceDial or reuseConnection)
      if addrs.anyIt(it in silent):
        await Future[void].Raising([CancelledError]).init("test_hp.silent")
      if fails:
        raise newException(DialFailedError, "unreachable")

    switch.connectStub = recordConnect
    let hp = HPService.new(nil, nil, ReachabilityObservers.new())

    for c in cases:
      checkpoint c.name
      calls.setLen(0)
      forcedOrReused.setLen(0)
      fails = not c.expected
      silent = c.silent
      discard switch.peerStore[AddressBook].del(peerId)
      switch.peerStore[AddressBook].set(peerId, c.verified, AddressConfidence.High)
      switch.peerStore[AddressBook][peerId] = c.book

      check:
        (await hp.tryStartingDirectConn(switch, peerId, dcutrClient.connectTimeout)) ==
          c.expected
        calls == (if c.dialed.len == 0: @[] else: @[c.dialed])
        forcedOrReused == newSeqWith(calls.len, false)

  test "direct dials use the address policies and never a DNS name":
    let
      switch = createSwitch()
      peerId = PeerId.random()
      addrs = toSeq(1 .. 3).mapIt(ma("/ip4/192.168.1." & $it & "/tcp/4001"))
      undialable = @[
        ma("/dns4/localhost/tcp/4001"),
        ma("/ip4/192.168.1.4/tcp/0"),
        ma("/ip4/0.0.0.0/tcp/4001"),
      ]
      hp = HPService.new(
        config = HPServiceConfig(
          allowPrivateAddrs: true,
          addressPolicy: proc(ma: MultiAddress): bool =
            ma != addrs[0],
        )
      )
    switch.peerStore.addressPolicy = proc(ma: MultiAddress): bool =
      ma != addrs[1]
    switch.peerStore[AddressBook][peerId] = undialable & addrs
    check hp.directDialAddrs(switch, peerId) == @[addrs[2]]

  template directConnection(restart: bool) =
    let autonatClientStub = AutonatClientStub.new(expectedDials = 1)
    autonatClientStub.answer = NotReachable
    let autonatService = AutonatService.new(autonatClientStub, rng(), maxQueueSize = 1)

    let relayClient = RelayClient.new()
    let privatePeerRelayAddr = newFuture[seq[MultiAddress]]()

    let publicPeerSwitch = createSwitch(RelayClient.new())

    proc checkMA(address: seq[MultiAddress]) =
      if not privatePeerRelayAddr.completed():
        privatePeerRelayAddr.complete(address)

    let autoRelayService = AutoRelayService.new(1, relayClient, checkMA, rng())

    let hpservice = HPService.new(
      autonatService,
      autoRelayService,
      config = HPServiceConfig(allowPrivateAddrs: true),
    )

    let privatePeerSwitch =
      createSwitch(relayClient, nameresolver = MockResolver.default())
    let peerSwitch = createSwitch()
    let switchRelay = createSwitch(Relay.new())

    await allFuturesRaising(
      switchRelay.start(),
      startHpSwitch(privatePeerSwitch, hpservice),
      publicPeerSwitch.start(),
      peerSwitch.start(),
    )
    if restart:
      await hpservice.stop(privatePeerSwitch)
      await hpservice.start(privatePeerSwitch)
      # Simulate a stop cancelled after the observer was unsubscribed.
      simulateObserverCleanup(hpservice)
      await hpservice.stop(privatePeerSwitch)
      await hpservice.start(privatePeerSwitch)

    publicPeerSwitch.addressManager.setAnnouncedAddrs(
      publicPeerSwitch.peerAddrs &
        @[ma("/dns4/localhost/") & publicPeerSwitch.peerAddrs[0][1].tryGet()]
    )
    await publicPeerSwitch.refreshAddresses()

    await privatePeerSwitch.connect(switchRelay)
    await privatePeerSwitch.connect(peerSwitch) # for autonat

    await publicPeerSwitch.connect(
      privatePeerSwitch.peerId, (await privatePeerRelayAddr)
    )

    checkUntilTimeoutCustom(10.seconds, 100.milliseconds):
      privatePeerSwitch.connManager.connCount(publicPeerSwitch.peerId) == 1
      not isRelayed(
        privatePeerSwitch.connManager.selectMuxer(publicPeerSwitch.peerId).connection
      )

    await allFuturesRaising(
      stopHpSwitch(privatePeerSwitch, hpservice),
      publicPeerSwitch.stop(),
      switchRelay.stop(),
      peerSwitch.stop(),
    )

  asyncTest "Direct connection works when the peer address is dialable":
    directConnection(false)

  asyncTest "Direct connection works after restarting HPService":
    directConnection(true)

  asyncTest "Direct connection works when the peer also announces a DNS address":
    let autonatClientStub = AutonatClientStub.new(expectedDials = 1)
    autonatClientStub.answer = NotReachable
    let autonatService = AutonatService.new(autonatClientStub, rng(), maxQueueSize = 1)

    let relayClient = RelayClient.new()
    let privatePeerRelayAddr = newFuture[seq[MultiAddress]]()

    let publicPeerSwitch = createSwitch(RelayClient.new())

    proc checkMA(address: seq[MultiAddress]) =
      if not privatePeerRelayAddr.completed():
        privatePeerRelayAddr.complete(address)

    let autoRelayService = AutoRelayService.new(1, relayClient, checkMA, rng())

    let hpservice = HPService.new(
      autonatService,
      autoRelayService,
      config = HPServiceConfig(allowPrivateAddrs: true),
    )

    let privatePeerSwitch =
      createSwitch(relayClient, nameResolver = MockResolver.default())
    let peerSwitch = createSwitch()
    let switchRelay = createSwitch(Relay.new())

    await allFuturesRaising(
      switchRelay.start(),
      startHpSwitch(privatePeerSwitch, hpservice),
      publicPeerSwitch.start(),
      peerSwitch.start(),
    )
    publicPeerSwitch.addressManager.setAnnouncedAddrs(
      publicPeerSwitch.peerAddrs &
        @[ma("/dns4/localhost/") & publicPeerSwitch.peerAddrs[0][1].tryGet()]
    )
    await publicPeerSwitch.refreshAddresses()

    await privatePeerSwitch.connect(switchRelay)
    await privatePeerSwitch.connect(peerSwitch) # for autonat

    await publicPeerSwitch.connect(
      privatePeerSwitch.peerId, (await privatePeerRelayAddr)
    )

    checkUntilTimeoutCustom(10.seconds, 100.milliseconds):
      privatePeerSwitch.connManager.connCount(publicPeerSwitch.peerId) == 1
      not isRelayed(
        privatePeerSwitch.connManager.selectMuxer(publicPeerSwitch.peerId).connection
      )

    await allFuturesRaising(
      stopHpSwitch(privatePeerSwitch, hpservice),
      publicPeerSwitch.stop(),
      switchRelay.stop(),
      peerSwitch.stop(),
    )

  proc holePunchingTest(
      initiatorConnectStub: connectStubType,
      rcvConnectStub: connectStubType,
      answer: NetworkReachability,
  ) {.async.} =
    # There's no check in this test cause it can't test hole punching locally. It exists just to be sure the rest of
    # the code works properly.

    let autonatClientStub1 = AutonatClientStub.new(expectedDials = 1)
    autonatClientStub1.answer = NotReachable
    let autonatService1 =
      AutonatService.new(autonatClientStub1, rng(), maxQueueSize = 1)

    let autonatClientStub2 = AutonatClientStub.new(expectedDials = 1)
    autonatClientStub2.answer = answer
    let autonatService2 =
      AutonatService.new(autonatClientStub2, rng(), maxQueueSize = 1)

    let relayClient1 = RelayClient.new()
    let relayClient2 = RelayClient.new()
    let privatePeerRelayAddr1 = newFuture[seq[MultiAddress]]()

    proc checkMA(address: seq[MultiAddress]) =
      if not privatePeerRelayAddr1.completed():
        privatePeerRelayAddr1.complete(address)

    let autoRelayService1 = AutoRelayService.new(1, relayClient1, checkMA, rng())
    let autoRelayService2 = AutoRelayService.new(1, relayClient2, nil, rng())

    let hpservice1 = HPService.new(autonatService1, autoRelayService1)
    let hpservice2 = HPService.new(autonatService2, autoRelayService2)

    let privatePeerSwitch1 =
      SwitchStub.new(createSwitch(relayClient1, nameresolver = MockResolver.default()))
    let privatePeerSwitch2 = SwitchStub.new(createSwitch(relayClient2))

    let switchRelay = createSwitch(Relay.new())
    let switchAux = createSwitch()
    let switchAux2 = createSwitch()
    let switchAux3 = createSwitch()
    let switchAux4 = createSwitch()

    await allFuturesRaising(
      switchRelay.start(),
      startHpSwitch(privatePeerSwitch1, hpservice1),
      startHpSwitch(privatePeerSwitch2, hpservice2),
      switchAux.start(),
      switchAux2.start(),
      switchAux3.start(),
      switchAux4.start(),
    )

    await privatePeerSwitch1.connect(switchRelay)
    await privatePeerSwitch2.connect(switchAux)

    await sleepAsync(100.millis)

    await privatePeerSwitch1.connect(switchAux2)
    await privatePeerSwitch1.connect(switchAux3)
    await privatePeerSwitch1.connect(switchAux4)

    await privatePeerSwitch2.connect(switchAux2)
    await privatePeerSwitch2.connect(switchAux3)
    await privatePeerSwitch2.connect(switchAux4)

    privatePeerSwitch1.connectStub = initiatorConnectStub
    await privatePeerSwitch2.connect(
      privatePeerSwitch1.peerId, (await privatePeerRelayAddr1)
    )
    privatePeerSwitch2.connectStub = rcvConnectStub

    # wait for hole punching to finish in the background
    await sleepAsync(300.millis)

    await allFuturesRaising(
      stopHpSwitch(privatePeerSwitch1, hpservice1),
      stopHpSwitch(privatePeerSwitch2, hpservice2),
      switchRelay.stop(),
      switchAux.stop(),
      switchAux2.stop(),
      switchAux3.stop(),
      switchAux4.stop(),
    )

  asyncTest "Hole punching when peers addresses are private":
    await holePunchingTest(nil, nil, NotReachable)

  asyncTest "Hole punching when peers addresses are private and there is an error in the initiator side":
    proc connectStub(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      self.connectStub = nil # this stub should be called only once
      raise newException(DialFailedError, "error")

    await holePunchingTest(connectStub, nil, Reachable)

  asyncTest "HPService keeps the relayed connection of a peer without a public address":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(config = HPServiceConfig(onUpgradeAttempt: log.record()))
    defer:
      await net.stop(hp)

    await net.startUpgrade(hp)
    await hp.waitUpgrades()
    check:
      hp.upgrades.len == 0
      log.attempts ==
        @[
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Skipped),
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Punch, HPUpgradeOutcome.Skipped),
        ]
      net.openConns() == (relayed: 1, direct: 0)

  asyncTest "HPService keeps the relayed connection when the upgrade fails":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config = HPServiceConfig(
          handshakeTimeout: 50.millis,
          allowPrivateAddrs: true,
          onUpgradeAttempt: log.record(),
        )
      )
    defer:
      await net.stop(hp)
    await net.public.mountStarted(ReceiverStub.new())
    net.private.stubDials()

    await net.startUpgrade(hp)
    await hp.waitUpgrades()
    check:
      hp.upgrades.len == 0
      log.attempts ==
        @[
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed),
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Punch, HPUpgradeOutcome.Failed),
        ]
      net.openConns() == (relayed: 1, direct: 0)

  asyncTest "HPService closes the relayed connection after a hole punch":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    await net.public.mountStarted(Dcutr.new(net.public, allowPrivateAddrs = true))
    net.private.stubDials()

    await net.startUpgrade(hp)
    await hp.waitUpgrades()
    check:
      net.openConns() == (relayed: 0, direct: 1)
      log.attempts ==
        @[
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed),
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Punch, HPUpgradeOutcome.Ok),
        ]
    await net.waitDirectIdentified()

  asyncTest "HPService reports a hole punch at both peers":
    let
      net = await RelayNetwork.start()
      logs = newSeqWith(2, AttemptLog())
      services = logs.mapIt(
        HPService.new(
          config =
            HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: it.record())
        )
      )
    defer:
      await allFutures(services[0].stop(net.private), services[1].stop(net.public))
      await net.stop()
    net.private.stubDials()

    services[1].config.relayCloseGrace = ZeroDuration
    await services[1].start(net.public)
    await net.startUpgrade(services[0])
    await allFutures(logs[0].waitAttempts(2), logs[1].waitAttempts(1))
    await allFutures(services[0].waitUpgrades(), services[1].waitUpgrades())
    check:
      net.openConns() == (relayed: 0, direct: 1)
      logs[0].attempts ==
        @[
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed),
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Punch, HPUpgradeOutcome.Ok),
        ]
      logs[0].peers == toHashSet([net.public.peerId])
      logs[1].attempts ==
        @[(HPUpgradeRole.Receiver, HPUpgradeMethod.Punch, HPUpgradeOutcome.Ok)]
      logs[1].peers == toHashSet([net.private.peerId])
    await net.waitDirectIdentified()

  asyncTest "HPService reports a served hole punch that opens no direct connection":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config = HPServiceConfig(
          connectTimeout: 50.millis,
          allowPrivateAddrs: true,
          onUpgradeAttempt: log.record(),
        )
      )
      noAddrs = newSeq[MultiAddress]()
    hp.config.peerCooldown = ZeroDuration
    defer:
      await net.stop(hp)
    net.public.stubDials()
    await hp.start(net.public)
    await net.connectOverRelay()

    # Without the Sync message, the peer ends the stream after the answer.
    for (peerAddrs, sendsSync, outcome) in [
      (noAddrs, true, HPUpgradeOutcome.Skipped),
      (net.private.peerAddrs, true, HPUpgradeOutcome.Failed),
      (net.private.peerAddrs, false, HPUpgradeOutcome.Failed),
    ]:
      checkpoint "addresses: " & $peerAddrs & ", sends the Sync message: " & $sendsSync
      log.attempts.setLen(0)
      let stream = await net.private.startPunch(net.public, peerAddrs)
      discard await stream.receive(MsgType.Connect)
      if sendsSync:
        await stream.send(MsgType.Sync, @[])
      await stream.close()
      await hp.waitUpgrades()
      check:
        hp.upgrades.len == 0
        log.attempts == @[(HPUpgradeRole.Receiver, HPUpgradeMethod.Punch, outcome)]

  asyncTest "HPService without a public address skips a hole punch that it serves":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(config = HPServiceConfig(onUpgradeAttempt: log.record()))
    defer:
      await net.stop(hp)
    await hp.start(net.public)
    await net.connectOverRelay()

    let stream = await net.private.startPunch(net.public)
    await log.waitAttempts(1)
    await hp.waitUpgrades()
    check log.attempts ==
      @[(HPUpgradeRole.Receiver, HPUpgradeMethod.Punch, HPUpgradeOutcome.Skipped)]
    await stream.close()

  asyncTest "HPService ignores a hole punch of a peer with a direct connection":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    await hp.start(net.public)
    await net.connectDirectly()
    check:
      await hp.refusesPunch(net.private.peerId)
      log.attempts.len == 0
    await net.waitDirectIdentified()

  asyncTest "HPService closes the relayed connection when the peer connects directly":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    let dials = net.private.stubDials(plain = DialBehavior.Hold)

    await net.startUpgrade(hp)
    await dials.holding.wait()
    await net.connectDirectly()
    dials.failHeld.fire()
    await hp.waitUpgrades()
    check:
      net.openConns() == (relayed: 0, direct: 1)
      log.attempts ==
        @[(HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Ok)]
    await net.waitDirectIdentified()

  asyncTest "relayed connection stays open for a grace period after the upgrade":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      closeGrace = 300.millis
      hp = HPService.new(
        config = HPServiceConfig(
          allowPrivateAddrs: true,
          onUpgradeAttempt: log.record(),
          relayCloseGrace: closeGrace,
        )
      )
    defer:
      await net.stop(hp)

    await hp.start(net.private)
    await net.connectOverRelay()
    await log.waitAttempts(1)
    await hp.waitUpgrades()
    check:
      net.openConns() == (relayed: 0, direct: 1)
      Moment.now() - log.lastEnd >= closeGrace
      hp.config.relayCloseGrace == closeGrace
      HPService.new().config.relayCloseGrace == 2.seconds

  asyncTest "shouldCloseRelay delays the close of the relayed connection":
    var
      mayClose = false
      checks = 0
    let
      checkedTwice = newAsyncEvent()
      net = await RelayNetwork.start()
      hp = HPService.new(
        config = HPServiceConfig(
          allowPrivateAddrs: true,
          shouldCloseRelay: proc(conn: RawConn): bool =
            checks.inc()
            if checks >= 2:
              checkedTwice.fire()
            mayClose and conn.isRelayed(),
        )
      )
    defer:
      await net.stop(hp)

    await net.startUpgrade(hp)
    await checkedTwice.wait()
    check net.openConns() == (relayed: 1, direct: 1)

    mayClose = true
    await hp.waitUpgrades()
    check net.openConns() == (relayed: 0, direct: 1)

  asyncTest "shouldCloseRelay delays the close for a limited time":
    var checks = 0
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config = HPServiceConfig(
          allowPrivateAddrs: true,
          shouldCloseRelay: proc(conn: RawConn): bool =
            checks.inc()
            false,
          onUpgradeAttempt: log.record(),
        )
      )
    defer:
      await net.stop(hp)
    hp.config.relayCloseTimeout = 300.millis

    await net.startUpgrade(hp)
    await hp.waitUpgrades()
    check:
      net.openConns() == (relayed: 0, direct: 1)
      checks > 0
      Moment.now() - log.lastEnd >= hp.config.relayCloseTimeout

  asyncTest "HPService keeps the relayed connection when the direct one is lost":
    var
      mayClose = false
      checks = 0
    let
      checked = newAsyncEvent()
      net = await RelayNetwork.start()
      hp = HPService.new(
        config = HPServiceConfig(
          allowPrivateAddrs: true,
          shouldCloseRelay: proc(conn: RawConn): bool =
            checks.inc()
            checked.fire()
            mayClose,
        )
      )
    defer:
      await net.stop(hp)

    await net.startUpgrade(hp)
    await checked.wait()
    let conns = net.private.connManager.getConnections(net.public.peerId).get()
    for conn in conns.mapIt(it.connection).filterIt(not it.isRelayed()):
      await conn.close()
    mayClose = true
    await hp.waitUpgrades()
    check:
      hp.upgrades.len == 0
      net.openConns() == (relayed: 1, direct: 0)

  asyncTest "peer that dialed over the relay starts no upgrade":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(config = HPServiceConfig(onUpgradeAttempt: log.record()))
    defer:
      await net.stop(hp)

    await hp.start(net.public)
    # The dial ends after the `Identified` event.
    await net.connectOverRelay()
    check:
      log.attempts.len == 0
      hp.upgrades.len == 0

  asyncTest "HPService starts no upgrade of a peer with a direct connection":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      bothIdentified = newAsyncEvent()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    var identified = 0
    net.private.connManager.addPeerEventHandler(
      proc(peerId: PeerId, event: PeerEvent) {.async: (raises: [CancelledError]).} =
        identified.inc()
        if identified == 2:
          bothIdentified.fire()
      ,
      PeerEventKind.Identified,
    )

    await hp.start(net.private)
    await net.connectDirectly()
    await net.connectOverRelay()
    await bothIdentified.wait()
    check:
      log.attempts.len == 0
      hp.upgrades.len == 0
      net.openConns() == (relayed: 1, direct: 1)

  asyncTest "HPService runs one upgrade for all the connections of a peer":
    let
      net = await RelayNetwork.start()
      hp = HPService.new(config = HPServiceConfig(allowPrivateAddrs: true))
      bothIdentified = newAsyncEvent()
    defer:
      await net.stop(hp)
    var identified, disconnected = 0
    net.private.connManager.addPeerEventHandler(
      proc(peerId: PeerId, event: PeerEvent) {.async: (raises: [CancelledError]).} =
        identified.inc()
        if identified == 2:
          bothIdentified.fire()
      ,
      PeerEventKind.Identified,
    )
    let oneDisconnected = newAsyncEvent()
    net.private.connManager.addConnEventHandler(
      proc(peerId: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
        disconnected.inc()
        oneDisconnected.fire(),
      ConnEventKind.Disconnected,
    )
    let dials = net.private.stubDials(plain = DialBehavior.Hold)
    await net.startUpgrade(hp)
    await net.connectOverRelay()
    await bothIdentified.wait()
    check dials.dialed.len == 1

    let conns = net.private.connManager.getConnections(net.public.peerId).get()
    await conns[0].connection.close()
    await oneDisconnected.wait()
    check:
      disconnected == 1
      hp.upgrades.len == 1
      net.openConns() == (relayed: 1, direct: 0)

  asyncTest "HPService without AutoNAT and AutoRelay only runs DCUtR":
    let
      node = createSwitch()
      hp = HPService.new()
    await node.start()
    defer:
      await node.stop()
    for transport in node.transports:
      transport.networkReachability = NetworkReachability.Reachable

    await hp.start(node)
    check:
      DcutrCodec in node.peerInfo.protocols
      hp.reachabilityObservers.isNil()
      node.transports.allIt(it.networkReachability == NetworkReachability.Reachable)
    await hp.stop(node)
    check:
      DcutrCodec notin node.peerInfo.protocols
      node.transports.allIt(it.networkReachability == NetworkReachability.Reachable)

  test "HPService needs a source of the reachability to run AutoRelay":
    let relay = AutoRelayService.new(1, RelayClient.new(), nil, rng())
    expect AssertionDefect:
      discard HPService.new(autoRelayService = relay)

  asyncTest "HPService without AutoRelay gives the reachability to the transports":
    let
      node = createSwitch()
      observers = ReachabilityObservers.new()
      hp = HPService.new(observers = observers)
    await node.start()
    defer:
      await node.stop()

    await hp.start(node)
    for reachability in [
      NetworkReachability.NotReachable, NetworkReachability.Reachable
    ]:
      await observers.notify(reachability, Opt.none(float))
      check node.transports.allIt(it.networkReachability == reachability)
    await hp.stop(node)
    check observers.len == 0

  asyncTest "HPService refuses a hole punch of a peer with a larger peer ID during its own":
    let
      keys = orderedKeys()
      net = await RelayNetwork.start(Opt.some(keys[0]), Opt.some(keys[1]))
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    await net.public.mountStarted(ReceiverStub.new(Opt.some(net.public.peerAddrs)))
    let dials = net.private.stubDials(coordinated = DialBehavior.Hold)
    await net.startUpgrade(hp)
    await dials.holding.wait()

    check:
      await hp.refusesPunch(net.public.peerId)
      dials.held == 1
      log.attempts ==
        @[(HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed)]

  asyncTest "HPService serves a hole punch of a peer with a smaller peer ID during its own":
    let
      keys = orderedKeys()
      net = await RelayNetwork.start(Opt.some(keys[1]), Opt.some(keys[0]))
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
      receiver = ReceiverStub.new(Opt.some(net.public.peerAddrs))
    defer:
      await net.stop(hp)
    await net.public.mountStarted(receiver)
    let dials = net.private.stubDials(coordinated = DialBehavior.Hold)
    await net.startUpgrade(hp)
    await dials.holding.wait()

    let stream = await net.public.startPunch(net.private)
    let answer = await stream.receive(MsgType.Connect)
    await receiver.ended.wait()
    check:
      answer.addrs == net.private.peerAddrs
      receiver.endError of LPStreamResetError
      dials.held == 0

    await stream.send(MsgType.Sync, @[])
    await dials.holding.wait()
    check:
      dials.dialed[^1] == net.public.peerAddrs
      hp.upgrades.len == 1
      log.attempts ==
        @[(HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed)]
    await stream.close()

  asyncTest "hole punch of the peer does not stop the close of the relayed connection":
    var
      mayClose = false
      checks = 0
    let
      checked = newAsyncEvent()
      keys = orderedKeys()
      net = await RelayNetwork.start(Opt.some(keys[1]), Opt.some(keys[0]))
      hp = HPService.new(
        config = HPServiceConfig(
          allowPrivateAddrs: true,
          shouldCloseRelay: proc(conn: RawConn): bool =
            checks.inc()
            checked.fire()
            mayClose,
        )
      )
    defer:
      await net.stop(hp)
    await net.startUpgrade(hp)
    await checked.wait()

    check await hp.refusesPunch(net.public.peerId)
    mayClose = true
    await hp.waitUpgrades()
    check net.openConns() == (relayed: 0, direct: 1)

  asyncTest "one hole punch works when both peers start one":
    let
      net = await RelayNetwork.start(maxConnsPerPeer = 4)
      services =
        newSeqWith(2, HPService.new(config = HPServiceConfig(allowPrivateAddrs: true)))
    defer:
      await allFutures(services[0].stop(net.private), services[1].stop(net.public))
      await net.stop()
    for (hp, switch) in [(services[0], net.private), (services[1], net.public)]:
      switch.stubDials(coordinated = DialBehavior.Real)
      hp.config.relayCloseGrace = ZeroDuration
      await hp.start(switch)

    let connChanged = newAsyncEvent()
    for kind in [ConnEventKind.Connected, ConnEventKind.Disconnected]:
      net.private.connManager.addConnEventHandler(
        proc(peerId: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
          connChanged.fire(),
        kind,
      )
    await allFuturesRaising(
      net.connectOverRelay(net.public, net.private),
      net.connectOverRelay(net.private, net.public),
    )
    while net.openConns() != (relayed: 0, direct: 1):
      connChanged.clear()
      await connChanged.wait()
    await allFutures(services[0].waitUpgrades(), services[1].waitUpgrades())
    check net.openConns() == (relayed: 0, direct: 1)

  asyncTest "HPService serves one hole punch of a peer at a time":
    let
      # This peer has priority over `net.public`, so the tie-break refuses nothing.
      keys = orderedKeys()
      net = await RelayNetwork.start(Opt.some(keys[0]), Opt.some(keys[1]))
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    let dials = net.public.stubDials(coordinated = DialBehavior.Hold)
    await hp.start(net.public)
    await net.connectOverRelay()

    let served = await net.private.startPunch(net.public)
    discard await served.receive(MsgType.Connect)
    check:
      await hp.refusesPunch(net.private.peerId)
      log.attempts.len == 0

    await served.send(MsgType.Sync, @[])
    await dials.holding.wait()
    await served.close()

  asyncTest "stopping HPService ends its upgrade and keeps the relayed connection":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop()
    let dials = net.private.stubDials(plain = DialBehavior.Hold)
    await net.startUpgrade(hp)
    await dials.holding.wait()

    await hp.stop(net.private)
    check:
      dials.held == 0
      log.attempts.len == 0
      net.openConns() == (relayed: 1, direct: 0)

  asyncTest "stopping HPService ends the hole punch that it serves":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop()
    let dials = net.public.stubDials(coordinated = DialBehavior.Hold)
    await hp.start(net.public)
    await net.connectOverRelay()
    let stream = await net.private.startPunch(net.public)
    discard await stream.receive(MsgType.Connect)
    await stream.send(MsgType.Sync, @[])
    await dials.holding.wait()

    await hp.stop(net.public)
    check:
      dials.held == 0
      log.attempts.len == 0
      net.openConns() == (relayed: 1, direct: 0)
    expect LPStreamResetError:
      discard await stream.readLp(1024)
    await stream.close()

  asyncTest "stopping HPService removes its event handlers":
    privateAccess(ConnManager)
    let
      node = createSwitch()
      hp = HPService.new()
    proc handlerCounts(): seq[int] =
      node.connManager.peerEvents.mapIt(it.len) &
        node.connManager.connEvents.mapIt(it.len)

    await node.start()
    defer:
      await node.stop()
    let before = handlerCounts()
    await hp.start(node)
    check handlerCounts() != before
    await hp.stop(node)
    check handlerCounts() == before

  asyncTest "stopped HPService serves no hole punch":
    let
      node = createSwitch()
      hp = HPService.new()
    await node.start()
    defer:
      await node.stop()
    await hp.start(node)
    let dcutr = hp.dcutr
    await hp.stop(node)

    let
      stream = RelayConnection.new(TestBufferStream.new(), 0, 0)
      served = dcutr.handler(stream, DcutrCodec)
    check served.finished()
    await allFutures(served.cancelAndWait(), stream.close())

  asyncTest "disconnected peer ends the upgrade of HPService":
    let
      net = await RelayNetwork.start()
      hp = HPService.new(config = HPServiceConfig(allowPrivateAddrs: true))
    defer:
      await net.stop(hp)
    let dials = net.private.stubDials(plain = DialBehavior.Hold)
    await net.startUpgrade(hp)
    await dials.holding.wait()

    await net.public.disconnect(net.private.peerId)
    await hp.waitUpgrades()
    check:
      dials.held == 0
      hp.upgrades.len == 0

  asyncTest "peer that disconnects during the handshake ends the upgrade":
    # Mplex resets the stream of the hole punch before it closes the connection.
    # Thus the hole punch can fail before this node knows of the disconnect.
    for muxer in TestMuxer:
      for role in HPUpgradeRole:
        checkpoint $muxer & ", " & $role
        let
          net = await RelayNetwork.start(muxer = muxer)
          log = AttemptLog()
          hp = HPService.new(
            config =
              HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
          )
        defer:
          await net.stop(hp)
        var expected: typeof(log.attempts)
        case role
        of HPUpgradeRole.Initiator:
          let receiver = ReceiverStub.new()
          await net.public.mountStarted(receiver)
          net.private.stubDials()
          await net.startUpgrade(hp)
          await receiver.connected.wait()
          await net.public.disconnect(net.private.peerId)
          expected = @[(role, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed)]
        of HPUpgradeRole.Receiver:
          await hp.start(net.public)
          await net.connectOverRelay()
          let stream = await net.private.startPunch(net.public)
          discard await stream.receive(MsgType.Connect)
          await net.private.disconnect(net.public.peerId)
          await stream.close()

        check hp.upgradeTasks.len == 1
        await hp.waitUpgrades()
        check hp.upgradeTasks.allIt(it.finished())
        check log.attempts in [
          expected, expected & @[(role, HPUpgradeMethod.Punch, HPUpgradeOutcome.Failed)]
        ]

  asyncTest "peer that disconnects before Joined ends the hole punch that HPService serves":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(allowPrivateAddrs: true, onUpgradeAttempt: log.record())
      )
      joins = newAsyncEvent()
      waitForJoins = proc(
          peerId: PeerId, event: ConnEvent
      ) {.async: (raises: [CancelledError]).} =
        await joins.wait()
    defer:
      await net.stop(hp)
    let dials = net.public.stubDials(coordinated = DialBehavior.Hold)
    await hp.start(net.public)
    let relayedOpen = newAsyncEvent()
    net.private.connManager.addConnEventHandler(
      proc(peerId: PeerId, event: ConnEvent) {.async: (raises: [CancelledError]).} =
        if peerId == net.public.peerId:
          relayedOpen.fire()
      ,
      ConnEventKind.Connected,
    )
    net.public.connManager.addConnEventHandler(waitForJoins, ConnEventKind.Connected)
    let connected = net.connectOverRelay()
    await relayedOpen.wait()
    check net.openConns() == (relayed: 1, direct: 0)

    let stream = await net.private.startPunch(net.public)
    discard await stream.receive(MsgType.Connect)
    await stream.send(MsgType.Sync, @[])
    await dials.holding.wait()
    check not connected.finished()

    await net.private.disconnect(net.public.peerId)
    await hp.waitUpgrades()
    check:
      dials.held == 0
      hp.upgrades.len == 0
      log.attempts.len == 0
    joins.fire()
    await allFutures(connected, stream.close())

  asyncTest "HPService applies its address policy to each dial and each message":
    let
      own = toSeq(1 .. 2).mapIt(ma("/ip4/127.0.0." & $it & "/tcp/4001"))
      peer = toSeq(3 .. 4).mapIt(ma("/ip4/127.0.0." & $it & "/tcp/4001"))
      net = await RelayNetwork.start()
      hp = HPService.new(
        config = HPServiceConfig(
          addressPolicy: proc(ma: MultiAddress): bool =
            ma in [own[0], peer[0]],
          connectTimeout: 50.millis,
          allowPrivateAddrs: true,
        )
      )
      receiver = ReceiverStub.new(Opt.some(peer))
    defer:
      await net.stop(hp)
    await net.public.mountStarted(receiver)
    for (switch, addrs) in [(net.private, own), (net.public, peer)]:
      switch.addressManager.setAnnouncedAddrs(addrs)
      await switch.refreshAddresses()
    # The policy refuses the best address, so the next source of addresses applies.
    net.private.addressManager.add(own[1], AddrSource.ExplicitIp)
    net.private.addressManager.update(own[1], AddrState.Confirmed)

    let dials = net.private.stubDials()
    await net.startUpgrade(hp)
    await receiver.synced.wait()
    await hp.waitUpgrades()
    check:
      hp.upgrades.len == 0
      receiver.connectMsg.addrs == own[0 .. 0]
      dials.dialed == @[peer[0 .. 0], peer[0 .. 0]]

    let stream = await net.public.startPunch(net.private)
    let answer = await stream.receive(MsgType.Connect)
    await stream.send(MsgType.Sync, @[])
    expect LPStreamResetError:
      discard await stream.readLp(1024)
    await stream.close()
    check:
      answer.addrs == own[0 .. 0]
      dials.dialed == @[peer[0 .. 0], peer[0 .. 0], peer[0 .. 0]]

  asyncTest "HPService limits the hole punch streams of its peers":
    let
      node = createSwitch()
      (peer, otherPeer) = (PeerId.random(), PeerId.random())
    await node.start()
    defer:
      await node.stop()

    let defaults = HPService.new().config
    check:
      defaults.maxIncomingStreamsTotal == 32
      defaults.maxIncomingStreamsPerPeer == 1
      defaults.peerCooldown == 30.seconds

    # Each limit applies alone, and 0 is no limit.
    for (total, perPeer, acceptsPeer, acceptsOther) in [
      (0, 0, true, true), (0, 1, false, true), (1, 0, false, false), (2, 1, false, true)
    ]:
      checkpoint "total: " & $total & ", for each peer: " & $perPeer
      let hp = HPService.new(
        config = HPServiceConfig(
          maxIncomingStreamsTotal: total, maxIncomingStreamsPerPeer: perPeer
        )
      )
      await hp.start(node)
      check:
        hp.dcutr.reserveIncoming(peer)
        hp.dcutr.canAcceptIncoming(peer) == acceptsPeer
        hp.dcutr.canAcceptIncoming(otherPeer) == acceptsOther
      hp.dcutr.releaseIncoming(peer)
      await hp.stop(node)

  asyncTest "HPService limits the time of a silent initiator",
    timeout = BelowDefaultTimeouts:
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(handshakeTimeout: 300.millis, onUpgradeAttempt: log.record())
      )
    defer:
      await net.stop(hp)
    await hp.start(net.public)
    await net.connectOverRelay()

    let stream = await net.private.dial(net.public.peerId, DcutrCodec)
    expect LPStreamResetError:
      discard await stream.readLp(1024)
    await stream.close()
    check log.attempts ==
      @[(HPUpgradeRole.Receiver, HPUpgradeMethod.Punch, HPUpgradeOutcome.Failed)]

  asyncTest "HPService gives no outcome for a peer that is not connected",
    timeout = BelowDefaultTimeouts:
    let
      node = createSwitch()
      log = AttemptLog()
      hp = HPService.new(
        config =
          HPServiceConfig(handshakeTimeout: 20.millis, onUpgradeAttempt: log.record())
      )
      stream = RelayConnection.new(TestBufferStream.new(), 0, 0)
    await node.start()
    await hp.start(node)
    defer:
      await hp.stop(node)
      await node.stop()

    await hp.dcutr.handler(stream, DcutrCodec)
    check:
      stream.wasResetLocally()
      log.attempts.len == 0

  asyncTest "HPService limits the time of each dial", timeout = BelowDefaultTimeouts:
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config = HPServiceConfig(
          connectTimeout: 50.millis,
          allowPrivateAddrs: true,
          onUpgradeAttempt: log.record(),
        )
      )
    defer:
      await net.stop(hp)
    await net.public.mountStarted(ReceiverStub.new(Opt.some(net.public.peerAddrs)))
    let dials =
      net.private.stubDials(plain = DialBehavior.Hold, coordinated = DialBehavior.Hold)

    await net.startUpgrade(hp)
    await hp.waitUpgrades()
    check:
      hp.upgrades.len == 0
      log.attempts ==
        @[
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Direct, HPUpgradeOutcome.Failed),
          (HPUpgradeRole.Initiator, HPUpgradeMethod.Punch, HPUpgradeOutcome.Failed),
        ]
      dials.dialed.len == 2

    let stream = await net.public.startPunch(net.private)
    discard await stream.receive(MsgType.Connect)
    await stream.send(MsgType.Sync, @[])
    expect LPStreamResetError:
      discard await stream.readLp(1024)
    await stream.close()
    check dials.dialed.len == 3

  asyncTest "HPService does not hold the Identified event during an upgrade":
    privateAccess(Switch)
    let
      net = await RelayNetwork.start()
      hp = HPService.new(config = HPServiceConfig(allowPrivateAddrs: true))
    defer:
      await net.stop(hp)
    let dials = net.private.stubDials(plain = DialBehavior.Hold)
    await net.startUpgrade(hp)
    await dials.holding.wait()
    await yieldTurn()
    check:
      dials.held == 1
      Switch(net.private).pendingUpgrades == 0

  asyncTest "HPService closes the relayed connection of a hole punch that it serves":
    let
      net = await RelayNetwork.start()
      hp = HPService.new(
        config = HPServiceConfig(allowPrivateAddrs: true, relayCloseGrace: ZeroDuration)
      )
    defer:
      await net.stop(hp)
    await hp.start(net.public)
    await net.connectOverRelay()
    let relayed = net.public.connManager.getConnections(net.private.peerId).get()
    net.private.stubDials()

    # The initiator does not close the relayed connection.
    let synced = await DcutrClient.new(allowPrivateAddrs = true).tryStartSync(
      net.private, net.public.peerId, net.private.peerAddrs
    )
    check synced.isOk()
    await relayed[0].connection.join()
    check:
      relayed.len == 1
      relayed[0].connection.isRelayed()
      net.public.hasDirectConnection(net.private.peerId)
    await net.waitDirectIdentified()

  asyncTest "peer that keeps its stream open can start the next hole punch",
    timeout = BelowDefaultTimeouts:
    let
      net = await RelayNetwork.start()
      hp = HPService.new(
        config = HPServiceConfig(
          handshakeTimeout: 100.millis,
          connectTimeout: 20.millis,
          allowPrivateAddrs: true,
          peerCooldown: ZeroDuration,
        )
      )
    defer:
      await net.stop(hp)
    await hp.start(net.public)
    await net.connectOverRelay()

    var streams: seq[Stream]
    for _ in 1 .. 3:
      let stream = await net.private.startPunch(net.public, newSeq[MultiAddress]())
      streams.add(stream)
      discard await stream.receive(MsgType.Connect)
      await stream.send(MsgType.Sync, @[])
      # The service resets the stream, because this peer does not close it.
      await allFutures(stream.join(), hp.waitUpgrades())
      await yieldTurn()
      expect LPStreamResetError:
        discard await stream.readLp(1024)
      check hp.dcutr.canAcceptIncoming(net.private.peerId)
    await allFutures(streams.mapIt(it.close()))

  asyncTest "HPService refuses a second hole punch of a peer during the cooldown":
    let
      net = await RelayNetwork.start()
      log = AttemptLog()
      hp = HPService.new(
        config = HPServiceConfig(
          connectTimeout: 20.millis,
          allowPrivateAddrs: true,
          onUpgradeAttempt: log.record(),
        )
      )
    defer:
      await net.stop(hp)
    let dials = net.public.stubDials()
    await hp.start(net.public)
    await net.connectOverRelay()

    let stream = await net.private.startPunch(net.public)
    discard await stream.receive(MsgType.Connect)
    await stream.send(MsgType.Sync, @[])
    expect LPStreamResetError:
      discard await stream.readLp(1024)
    await stream.close()
    check:
      await hp.refusesPunch(net.private.peerId)
      dials.dialed.len == 1
      log.attempts ==
        @[(HPUpgradeRole.Receiver, HPUpgradeMethod.Punch, HPUpgradeOutcome.Failed)]

  asyncTest "direct dial works when the relayed connection uses the peer limit":
    let
      net = await RelayNetwork.start(maxConnsPerPeer = 1)
      hp = HPService.new(config = HPServiceConfig(allowPrivateAddrs: true))
    defer:
      await net.stop(hp)
    await net.connectOverRelay()
    let accepted =
      net.public.connManager.expectConnection(net.private.peerId, Direction.In)
    net.private.peerStore[AddressBook][net.public.peerId] = net.public.peerAddrs

    check:
      not await hp.tryStartingDirectConn(net.private, net.public.peerId, ZeroDuration)
      await hp.tryStartingDirectConn(net.private, net.public.peerId, 5.seconds)
      net.private.hasDirectConnection(net.public.peerId)
    discard await accepted
    await net.waitDirectIdentified()

  asyncTest "HPService counts each attempt and its outcome":
    proc count(role, methodKind: string): float64 =
      {.gcsafe.}:
        metricValue(libp2p_dcutr_punch_attempts, [role, methodKind])

    proc count(role, methodKind, outcome: string): float64 =
      {.gcsafe.}:
        metricValue(libp2p_dcutr_punch_results, [role, methodKind, outcome])

    let
      hp = HPService.new()
      peerId = PeerId.random()
    for (role, roleLabel) in [
      (HPUpgradeRole.Initiator, "initiator"), (HPUpgradeRole.Receiver, "receiver")
    ]:
      for (methodKind, methodLabel) in [
        (HPUpgradeMethod.Direct, "direct"), (HPUpgradeMethod.Punch, "dcutr")
      ]:
        for (outcome, outcomeLabel) in [
          (HPUpgradeOutcome.Ok, "ok"),
          (HPUpgradeOutcome.Failed, "failed"),
          (HPUpgradeOutcome.Skipped, "skipped"),
        ]:
          checkpoint roleLabel & ", " & methodLabel & ", " & outcomeLabel
          let
            attempts = count(roleLabel, methodLabel)
            results = count(roleLabel, methodLabel, outcomeLabel)
            # A direct dial without an address is not an attempt.
            added =
              if methodLabel == "direct" and outcomeLabel == "skipped": 0.0 else: 1.0
          hp.reportAttempt(peerId, role, methodKind, outcome)
          check:
            count(roleLabel, methodLabel) == attempts + added
            count(roleLabel, methodLabel, outcomeLabel) == results + added

  asyncTest "upgrade after a reconnect waits for the end of the cancelled one":
    let
      net = await RelayNetwork.start()
      hp = HPService.new(config = HPServiceConfig(allowPrivateAddrs: true))
      dialStarted = newAsyncQueue[int]()
      identified = newAsyncQueue[PeerId]()
      release = newAsyncEvent()
    defer:
      await net.stop(hp)
    var running, maxRunning = 0
    net.private.connectStub = proc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      running.inc()
      maxRunning = max(maxRunning, running)
      defer:
        # The peer connects again before the end of this dial.
        await noCancel release.wait()
        running.dec()
      await dialStarted.put(running)
      await waitForCancellation()

    proc onIdentified(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      await identified.put(peerId)

    net.private.connManager.addPeerEventHandler(onIdentified, PeerEventKind.Identified)

    await net.startUpgrade(hp)
    discard await identified.get()
    discard await dialStarted.get()
    await net.public.disconnect(net.private.peerId)
    await net.connectOverRelay()
    while (await identified.get()) != net.public.peerId:
      discard
    await sleepAsync(50.millis)
    check dialStarted.len == 0

    release.fire()
    discard await dialStarted.get()
    check maxRunning == 1

  asyncTest "concurrent stops of HPService stop it one time":
    let
      node = createSwitch()
      probe = FailingProbe(reachabilityObservers: ReachabilityObservers.new())
      hp = HPService.new(probe)
    await node.start()
    defer:
      await node.stop()
    await hp.start(node)
    await allFutures(hp.stop(node), hp.stop(node))
    check:
      probe.stops == 1
      probe.reachabilityObservers.len == 0
      DcutrCodec notin node.peerInfo.protocols

  asyncTest "HPService tracks each upgrade by id across finished and superseded tasks":
    privateAccess(hpservice.Upgrade)
    let
      net = await RelayNetwork.start()
      hp = HPService.new(config = HPServiceConfig(allowPrivateAddrs: true))
      dialStarted = newAsyncEvent()
      identified = newAsyncEvent()
    defer:
      await net.stop(hp)
    net.private.connectStub = proc(
        self: SwitchStub,
        peerId: PeerId,
        addrs: seq[MultiAddress],
        forceDial = false,
        reuseConnection = true,
        dir = Direction.Out,
        bypassBackoff = false,
    ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
      dialStarted.fire()
      await waitForCancellation()

    proc onIdentified(
        peerId: PeerId, event: PeerEvent
    ) {.async: (raises: [CancelledError]).} =
      if peerId == net.public.peerId:
        identified.fire()

    net.private.connManager.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
    await net.connectOverRelay()
    await identified.wait()
    await hp.start(net.private)
    let peerId = net.public.peerId

    # A finished stale entry in `upgrades` must not make the next task self-abort.
    proc finishedTask(): Future[void] {.async: (raises: [CancelledError]).} =
      discard

    hp.upgrades[peerId] = hpservice.Upgrade(
      id: 1, role: HPUpgradeRole.Initiator, task: finishedTask(), ending: true
    )
    await hp.newConnectedPeerHandler(peerId, PeerEvent(kind: PeerEventKind.Identified))
    await dialStarted.wait()

    # A superseded upgrade id is aborted even when the replacement shares the same role.
    let firstId = hp.upgrades[peerId].id
    let nextId = hp.reserveUpgrade(peerId, HPUpgradeRole.Initiator)
    check:
      nextId != firstId
      hp.isAborted(net.private, peerId, firstId)
      not hp.isAborted(net.private, peerId, nextId)
