# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[importutils, sequtils, tables]
import chronos
import
  ../../../libp2p/[
    address_manager,
    builders,
    switch,
    crypto/crypto,
    protocols/connectivity/relay/relay,
    protocols/connectivity/relay/client,
    protocols/connectivity/relay/utils,
    services/autorelayservice,
    utils/future,
    wire,
  ]
import ../../stubs/relaystub
import ../../tools/[unittest, crypto, switch_builder, multiaddress]

proc createSwitch(r: Relay, identifyPusher = false): Switch =
  return makeStandardSwitchBuilder(TcpAutoAddress)
    .withCircuitRelay(r)
    .withIdentifyPusher(identifyPusher)
    .build()

proc startAutorelaySwitch(switch: Switch, service: AutoRelayService) {.async.} =
  await switch.start()
  await service.start(switch)

proc stopAutorelaySwitch(switch: Switch, service: AutoRelayService) {.async.} =
  try:
    await service.stop(switch)
  finally:
    await switch.stop()

proc buildRelayMA(switchRelay: Switch, switchClient: Switch): seq[MultiAddress] =
  var addrs: seq[MultiAddress]
  for i in 0 ..< switchRelay.peerAddrs.len():
    addrs.add(
      MultiAddress
        .init(
          $switchRelay.peerAddrs[i] & "/p2p/" & $switchRelay.peerId & "/p2p-circuit"
        )
        .get()
    )
  addrs

proc connectForPush(client, relay: Switch) {.async.} =
  ## Connects `client` to `relay`, and waits until `relay` can push to `client`.
  let identified = newFuture[void]()
  proc onIdentified(
      peerId: PeerId, event: PeerEvent
  ) {.async: (raises: [CancelledError]).} =
    if peerId == client.peerId:
      identified.completeOnce()

  # `IdentifyPusher` added its handler first, thus it knows the peer before this one.
  relay.addPeerEventHandler(onIdentified, PeerEventKind.Identified)
  defer:
    relay.removePeerEventHandler(onIdentified, PeerEventKind.Identified)
  await client.connect(relay)
  await identified

proc startHop(switch: Switch): Future[Relay] {.async.} =
  ## Starts a hop server on a switch that is in operation.
  let relay = Relay.new()
  relay.setup(switch)
  await relay.start()
  switch.mount(relay)
  relay

proc stopHop(switch: Switch, relay: Relay) {.async.} =
  check switch.unmount(relay)
  await relay.stop()

proc yieldTurn(): Future[void] =
  ## Schedules resumption behind any callbacks already queued on the event loop.
  let fut = newFuture[void]("yieldTurn")
  callSoon(
    proc(udata: pointer) {.gcsafe.} =
      fut.complete()
  )
  fut

suite "Autorelay":
  asyncTeardown:
    checkTrackers()

  var
    switchRelay {.threadvar.}: Switch
    switchClient {.threadvar.}: Switch
    relayClient {.threadvar.}: RelayClient
    autorelay {.threadvar.}: AutoRelayService

  asyncTest "Simple test":
    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    let fut = newFuture[void]()
    proc checkMA(addresses: seq[MultiAddress]) =
      if not fut.finished:
        check:
          addresses == buildRelayMA(switchRelay, switchClient)
        fut.complete()

    autorelay = AutoRelayService.new(3, relayClient, checkMA, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    await switchClient.connect(switchRelay)
    await fut
    let addresses = autorelay.getAddresses()
    check:
      addresses == buildRelayMA(switchRelay, switchClient)
    await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())

  asyncTest "Connect after starting switches":
    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    let fut = newFuture[void]()
    proc checkMA(address: seq[MultiAddress]) =
      if not fut.finished:
        check:
          address == buildRelayMA(switchRelay, switchClient)
        fut.complete()

    let autorelay = AutoRelayService.new(3, relayClient, checkMA, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    await sleepAsync(250.millis)
    await switchClient.connect(switchRelay)
    await fut
    let addresses = autorelay.getAddresses()

    check:
      addresses == buildRelayMA(switchRelay, switchClient)
    for address in addresses:
      check address in switchClient.peerAddrs

    await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())

  asyncTest "a confirmed direct address withdraws only the same-family relay address":
    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(3, relayClient, nil, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())
    await switchClient.connect(switchRelay)

    # the relay listens on IPv4, so its circuit addresses are the IPv4 family
    let
      relayMAs = buildRelayMA(switchRelay, switchClient)
      manager = switchClient.addressManager
      directIp6 = ma("/ip6/2a01::1/tcp/1")
      directIp4 = ma("/ip4/1.2.3.4/tcp/1")
      directPrivate = ma("/ip4/192.168.1.20/tcp/1")

    checkUntilTimeout:
      relayMAs.allIt(it in switchClient.peerAddrs)

    manager.add(directIp6, AddrSource.Upnp)
    manager.update(directIp6, AddrState.Confirmed)
    await switchClient.refreshAddresses()
    for relayMA in relayMAs:
      check relayMA in switchClient.peerAddrs

    # a confirmed private address proves only LAN reachability: the relay stays
    manager.add(directPrivate, AddrSource.Upnp)
    manager.update(directPrivate, AddrState.Confirmed)
    await switchClient.refreshAddresses()
    for relayMA in relayMAs:
      check relayMA in switchClient.peerAddrs

    manager.add(directIp4, AddrSource.Upnp)
    manager.update(directIp4, AddrState.Confirmed)
    await switchClient.refreshAddresses()
    for relayMA in relayMAs:
      check relayMA notin switchClient.peerAddrs

    manager.update(directIp4, AddrState.Unreachable)
    await switchClient.refreshAddresses()
    for relayMA in relayMAs:
      check relayMA in switchClient.peerAddrs

  asyncTest "an expired confirmed mapping restores the relay immediately":
    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(3, relayClient, nil, rng())
    switchClient = createSwitch(relayClient)

    let
      directAddr = ma("/ip4/1.2.3.4/tcp/1")
      manager = switchClient.addressManager
    var mappingAvailable = true
    proc mappingMapper(
        listenAddrs: seq[MultiAddress]
    ): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
      if mappingAvailable:
        return listenAddrs & directAddr
      listenAddrs

    # registered before AutoRelay starts, so it produces before the relay mapper runs
    manager.addMapper(mappingMapper, AddrSource.Upnp)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())
    await switchClient.connect(switchRelay)
    let relayMAs = buildRelayMA(switchRelay, switchClient)

    checkUntilTimeout:
      relayMAs.allIt(it in switchClient.peerAddrs)

    manager.update(directAddr, AddrState.Confirmed)
    await switchClient.refreshAddresses()
    check relayMAs.allIt(it notin switchClient.peerAddrs)

    # the candidate stays confirmed until this pass ends, so AutoRelay reads the pass
    mappingAvailable = false
    await switchClient.refreshAddresses()
    check relayMAs.allIt(it in switchClient.peerAddrs)

  asyncTest "stopping cancels an in-flight reservation":
    let
      relay = Relay.new()
      reservationRequested = newFuture[void]()
      reservationHandled = newFuture[void]()
      answerReservation = newAsyncEvent()
      relayHandler = relay.handler

    # the relay takes the reservation request and holds its response back
    relay.handler = proc(
        stream: Stream, proto: ProtoCodec
    ) {.async: (raises: [CancelledError]).} =
      reservationRequested.completeOnce()
      await answerReservation.wait()
      try:
        await relayHandler(stream, proto)
      finally:
        reservationHandled.completeOnce()

    switchRelay = createSwitch(relay)
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(3, relayClient, nil, rng())
    switchClient = createSwitch(relayClient)

    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())
    await switchClient.connect(switchRelay)

    # stop the service while the reservation is still unanswered
    await reservationRequested
    await autorelay.stop(switchClient)

    # from here on, anything reaching relayAddresses was written by a stopped service
    check autorelay.getAddresses().len == 0

    answerReservation.fire()
    await reservationHandled
    check autorelay.getAddresses().len == 0

  asyncTest "stop and restart drain reservation and backoff workers":
    privateAccess(AutoRelayService)
    let reservationAvailable = newAsyncEvent()
    proc onReservation(addresses: seq[MultiAddress]) =
      if addresses.len > 0:
        reservationAvailable.fire()

    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient)
    switchRelay = createSwitch(Relay.new())
    await allFutures(switchClient.start(), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())

    await autorelay.start(switchClient)
    await autorelay.stop(switchClient)
    check:
      not autorelay.isRunning()
      autorelay.runner.isNil()

    await autorelay.start(switchClient)
    await switchClient.connect(switchRelay)
    await reservationAvailable.wait()
    check autorelay.getAddresses().len > 0
    reservationAvailable.clear()
    let
      worker = autorelay.relayPeers[switchRelay.peerId]
      runner = autorelay.runner
    await autorelay.stop(switchClient)
    await autorelay.start(switchClient)
    check:
      runner.finished()
      worker.finished()
      autorelay.isRunning()
    await reservationAvailable.wait()
    check:
      autorelay.getAddresses().len > 0
      autorelay.relayPeers.len == 1

    await switchClient.disconnect(switchRelay.peerId)
    checkUntilTimeout:
      switchRelay.peerId in autorelay.backingOff
    let backoff = autorelay.backingOff[switchRelay.peerId]
    await autorelay.stop(switchClient)
    check:
      backoff.finished()
      autorelay.backingOff.len == 0
      autorelay.relayPeers.len == 0

  asyncTest "restart does not announce the previous cycle's relay address":
    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(3, relayClient, nil, rng())
    switchClient = createSwitch(relayClient)

    # the relay switch is stopped mid-test, so it is not in the deferred stop
    await startAutorelaySwitch(switchClient, autorelay)
    defer:
      await stopAutorelaySwitch(switchClient, autorelay)
    await switchRelay.start()
    await switchClient.connect(switchRelay)

    let relayMAs = buildRelayMA(switchRelay, switchClient)
    checkUntilTimeout:
      relayMAs.allIt(it in switchClient.peerAddrs)

    await autorelay.stop(switchClient)
    check:
      relayMAs.allIt(it notin switchClient.peerAddrs)
      autorelay.getAddresses().len == 0

    # the relay is gone, so this cycle reserves nothing of its own
    await switchRelay.stop()
    await autorelay.start(switchClient)
    check relayMAs.allIt(it notin switchClient.peerAddrs)

    check autorelay.getAddresses().len == 0

  asyncTest "losing the last relay withdraws its announced address":
    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, nil, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())
    await switchClient.connect(switchRelay)
    let relayMAs = buildRelayMA(switchRelay, switchClient)
    checkUntilTimeout:
      autorelay.getAddresses() == relayMAs
    await switchRelay.stop()
    checkUntilTimeout:
      autorelay.getAddresses().len == 0
      relayMAs.allIt(it notin switchClient.peerAddrs)

  asyncTest "a relay without a usable address leaves its slot to a different relay":
    privateAccess(AutoRelayService)
    let
      unusableRelay = createSwitch(nil)
      otherPeerAddr = ma("/ip4/127.0.0.1/tcp/4001/p2p/" & $PeerId.random())
      withdrawn = newFuture[void]()
      reserved = newFuture[void]()
    unusableRelay.mount(
      HopStub.new(
        proc(): seq[MultiAddress] =
          @[otherPeerAddr]
      )
    )

    proc onReservation(addresses: seq[MultiAddress]) =
      if addresses.len == 0:
        withdrawn.completeOnce()
      else:
        reserved.completeOnce()

    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(
      startAutorelaySwitch(switchClient, autorelay),
      unusableRelay.start(),
      switchRelay.start(),
    )
    defer:
      await allFutures(
        stopAutorelaySwitch(switchClient, autorelay),
        unusableRelay.stop(),
        switchRelay.stop(),
      )

    await switchClient.connect(unusableRelay)
    await withdrawn
    check:
      unusableRelay.peerId in autorelay.backingOff
      autorelay.reservedRelayAddresses().len == 0

    await switchClient.connect(switchRelay)
    await reserved
    check autorelay.reservedRelayAddresses() ==
      {switchRelay.peerId: buildRelayMA(switchRelay, switchClient)}.toTable()

  asyncTest "reservedRelayAddresses gives the addresses of each relay":
    let
      rel1 = createSwitch(Relay.new())
      rel2 = createSwitch(Relay.new())
      updated = newAsyncEvent()
    var latestLen = 0
    proc onReservation(addresses: seq[MultiAddress]) {.gcsafe, raises: [].} =
      latestLen = addresses.len
      updated.fire()

    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(2, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(
      startAutorelaySwitch(switchClient, autorelay), rel1.start(), rel2.start()
    )
    defer:
      await allFutures(
        stopAutorelaySwitch(switchClient, autorelay), rel1.stop(), rel2.stop()
      )
    check autorelay.reservedRelayAddresses().len == 0

    let
      addrs1 = buildRelayMA(rel1, switchClient)
      addrs2 = buildRelayMA(rel2, switchClient)
    await switchClient.connect(rel1)
    await switchClient.connect(rel2)
    while latestLen != addrs1.len + addrs2.len:
      updated.clear()
      await updated.wait()
    check autorelay.reservedRelayAddresses() ==
      {rel1.peerId: addrs1, rel2.peerId: addrs2}.toTable()

    await switchClient.disconnect(rel1.peerId)
    while latestLen != addrs2.len:
      updated.clear()
      await updated.wait()
    check autorelay.reservedRelayAddresses() == {rel2.peerId: addrs2}.toTable()

    await autorelay.stop(switchClient)
    check autorelay.reservedRelayAddresses().len == 0

  asyncTest "a relay on a memory transport gives no reservation":
    # Peers on other hosts cannot dial a memory address.
    proc createMemorySwitch(r: Relay): Switch =
      makeStandardSwitchBuilder(MemoryAutoAddress()).withCircuitRelay(r).build()

    switchRelay = createMemorySwitch(Relay.new())
    relayClient = RelayClient.new()
    switchClient = createMemorySwitch(relayClient)
    await allFutures(switchClient.start(), switchRelay.start())
    defer:
      await allFutures(switchClient.stop(), switchRelay.stop())

    await switchClient.connect(switchRelay)
    let rsvp = await relayClient.tryReserve(switchRelay.peerId)
    check rsvp.isOfError(ReservationFailedCause)

  asyncTest "stop tells the reservation handler that no address remains":
    var reports: seq[seq[MultiAddress]]
    let reserved = newFuture[void]()
    proc onReservation(addresses: seq[MultiAddress]) =
      reports.add(addresses)
      if addresses.len > 0:
        reserved.completeOnce()

    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())

    # An idle service has no address to remove.
    await autorelay.stop(switchClient)
    check reports.len == 0

    await autorelay.start(switchClient)
    await switchClient.connect(switchRelay)
    await reserved
    let relayMAs = buildRelayMA(switchRelay, switchClient)
    check reports == @[relayMAs]

    await autorelay.stop(switchClient)
    check reports == @[relayMAs, newSeq[MultiAddress]()]

    # A second stop has no effect.
    await autorelay.stop(switchClient)
    check reports.len == 2

  asyncTest "Three relays connections":
    type RelayReservationState = enum
      Relay1Reserved
      Relay1AndRelay2Reserved
        # Although switchClient is connected to rel3, rel3 isn't reserved due to the maximum number of relays set to 2.
      Relay2UnreservedAndRelay1Reserved
      Relay1AndRelay3Reserved

    var state = Relay1Reserved
    let
      rel1 = createSwitch(Relay.new())
      rel2 = createSwitch(Relay.new())
      rel3 = createSwitch(Relay.new())
      rel1Checked = newFuture[void]()
      rel1And2Checked = newFuture[void]()
    relayClient = RelayClient.new()

    proc containsAll(addresses, expected: seq[MultiAddress]): bool =
      for a in expected:
        if a notin addresses:
          return false
      true

    proc checkMA(addresses: seq[MultiAddress]) =
      if state == Relay1Reserved or state == Relay2UnreservedAndRelay1Reserved:
        let relayMAs = buildRelayMA(rel1, switchClient)
        for relayMA in relayMAs:
          check:
            relayMA in addresses
        if state == Relay1Reserved:
          if not rel1Checked.finished:
            state = Relay1AndRelay2Reserved
            rel1Checked.complete()
        elif state == Relay2UnreservedAndRelay1Reserved:
          state = Relay1AndRelay3Reserved
      elif state == Relay1AndRelay2Reserved:
        let relay1MAs = buildRelayMA(rel1, switchClient)
        for relayMA in relay1MAs:
          check:
            relayMA in addresses
        let relay2MAs = buildRelayMA(rel2, switchClient)
        for relayMA in relay2MAs:
          check:
            relayMA in addresses
        if not rel1And2Checked.finished:
          state = Relay2UnreservedAndRelay1Reserved
          rel1And2Checked.complete()
      elif state == Relay1AndRelay3Reserved:
        discard # final state is checked below with retry/polling

    let autorelay = AutoRelayService.new(maxNumRelays = 2, relayClient, checkMA, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(
      startAutorelaySwitch(switchClient, autorelay),
      rel1.start(),
      rel2.start(),
      rel3.start(),
    )
    await switchClient.connect(rel1)
    await rel1Checked
    await switchClient.connect(rel2)
    await switchClient.connect(rel3)
    await rel1And2Checked
    await rel2.stop()

    # final state check
    let relay1MAs = buildRelayMA(rel1, switchClient)
    let relay3MAs = buildRelayMA(rel3, switchClient)
    checkUntilTimeout:
      block:
        let addresses = autorelay.getAddresses()
        containsAll(addresses, relay1MAs) and containsAll(addresses, relay3MAs)

    await allFutures(
      stopAutorelaySwitch(switchClient, autorelay), rel1.stop(), rel3.stop()
    )

  asyncTest "a connected peer that starts its hop server gives a reservation":
    privateAccess(AutoRelayService)
    let reserved = newFuture[seq[MultiAddress]]()
    proc onReservation(addresses: seq[MultiAddress]) =
      reserved.completeOnce(addresses)

    switchRelay = createSwitch(nil, identifyPusher = true)
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient, identifyPusher = true)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())

    await switchClient.connectForPush(switchRelay)
    # The service read the `Identified` event, and it found no relay.
    await yieldTurn()
    check:
      not autorelay.peerAvailable.isSet()
      autorelay.relayPeers.len == 0

    discard await switchRelay.startHop()
    let relayMAs = buildRelayMA(switchRelay, switchClient)
    check:
      (await reserved) == relayMAs
      autorelay.getAddresses() == relayMAs
      relayMAs.allIt(it in switchClient.peerAddrs)

  asyncTest "a relay that stops its hop server loses only its own reservation":
    privateAccess(AutoRelayService)
    privateAccess(Switch)
    let
      stoppedHop = Relay.new()
      rel1 = createSwitch(stoppedHop, identifyPusher = true)
      rel2 = createSwitch(Relay.new(), identifyPusher = true)
    var updates: seq[seq[MultiAddress]]
    let updated = newAsyncEvent()
    proc onReservation(addresses: seq[MultiAddress]) =
      updates.add(addresses)
      updated.fire()

    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(2, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient, identifyPusher = true)
    await allFutures(
      startAutorelaySwitch(switchClient, autorelay), rel1.start(), rel2.start()
    )
    defer:
      await allFutures(
        stopAutorelaySwitch(switchClient, autorelay), rel1.stop(), rel2.stop()
      )
    await switchClient.connectForPush(rel1)
    await switchClient.connectForPush(rel2)
    let
      relay1MAs = buildRelayMA(rel1, switchClient)
      relay2MAs = buildRelayMA(rel2, switchClient)
    while updates.len < 2:
      updated.clear()
      await updated.wait()
    check:
      updates.len == 2
      (relay1MAs & relay2MAs).allIt(it in switchClient.peerAddrs)
    let healthyReservation = autorelay.relayPeers[rel2.peerId]
    updates.setLen(0)

    await rel1.stopHop(stoppedHop)
    while updates.len < 1:
      updated.clear()
      await updated.wait()
    if not switchClient.addressRefreshFut.isNil():
      await switchClient.addressRefreshFut
    check:
      autorelay.getAddresses() == relay2MAs
      relay1MAs.allIt(it notin switchClient.peerAddrs)
      switchClient.isConnected(rel1)
      rel1.peerId notin autorelay.relayPeers
      autorelay.relayPeers[rel2.peerId] == healthyReservation
      not healthyReservation.finished()
      relay2MAs.allIt(it in switchClient.peerAddrs)
      # There was only one update, thus the addresses of the healthy relay stayed.
      updates == @[relay2MAs]

  asyncTest "a relay that stops its hop server leaves its slot to a different relay":
    privateAccess(AutoRelayService)
    let
      stoppedHop = Relay.new()
      rel1 = createSwitch(stoppedHop, identifyPusher = true)
      rel2 = createSwitch(nil, identifyPusher = true)
      updated = newAsyncEvent()
    var latest: seq[MultiAddress]
    proc onReservation(addresses: seq[MultiAddress]) {.gcsafe, raises: [].} =
      latest = addresses
      updated.fire()

    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient, identifyPusher = true)
    await allFutures(
      startAutorelaySwitch(switchClient, autorelay), rel1.start(), rel2.start()
    )
    defer:
      await allFutures(
        stopAutorelaySwitch(switchClient, autorelay), rel1.stop(), rel2.stop()
      )
    await switchClient.connectForPush(rel1)
    await switchClient.connectForPush(rel2)
    let
      relay1MAs = buildRelayMA(rel1, switchClient)
      relay2MAs = buildRelayMA(rel2, switchClient)
    while latest != relay1MAs:
      updated.clear()
      await updated.wait()
    check autorelay.getAddresses() == relay1MAs

    # The only slot is in use, thus the second relay waits.
    let rel2HopSeen = newFuture[void]()
    let protoBook = switchClient.peerStore[ProtoBook]
    proc onProtoChanged(peerId: PeerId) {.gcsafe, raises: [].} =
      if peerId == rel2.peerId and RelayV2HopCodec in protoBook[peerId]:
        rel2HopSeen.completeOnce()

    protoBook.addHandler(onProtoChanged)
    defer:
      protoBook.removeHandler(onProtoChanged)
    discard await rel2.startHop()
    await rel2HopSeen
    check toSeq(autorelay.relayPeers.keys) == @[rel1.peerId]

    privateAccess(Switch)
    await rel1.stopHop(stoppedHop)
    while latest != relay2MAs:
      updated.clear()
      await updated.wait()
    if not switchClient.addressRefreshFut.isNil():
      await switchClient.addressRefreshFut
    check:
      autorelay.getAddresses() == relay2MAs
      relay2MAs.allIt(it in switchClient.peerAddrs)
      relay1MAs.allIt(it notin switchClient.peerAddrs)

  asyncTest "a deleted ProtoBook entry keeps the reservation":
    privateAccess(AutoRelayService)
    let reserved = newFuture[seq[MultiAddress]]()
    proc onReservation(addresses: seq[MultiAddress]) =
      reserved.completeOnce(addresses)

    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(startAutorelaySwitch(switchClient, autorelay), switchRelay.start())
    defer:
      await allFutures(stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop())
    await switchClient.connect(switchRelay)
    let relayMAs = buildRelayMA(switchRelay, switchClient)
    check:
      (await reserved) == relayMAs
      autorelay.getAddresses() == relayMAs
    let reservation = autorelay.relayPeers[switchRelay.peerId]

    check switchClient.peerStore[ProtoBook].del(switchRelay.peerId)
    await yieldTurn()
    check:
      not reservation.finished()
      autorelay.getAddresses() == relayMAs

  asyncTest "a protocol update wakes the service only for a peer that it can use":
    privateAccess(AutoRelayService)
    let
      other = createSwitch(nil)
      reserved = newFuture[void]()
    proc onReservation(addresses: seq[MultiAddress]) =
      if addresses.len > 0:
        reserved.completeOnce()

    switchRelay = createSwitch(Relay.new())
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(2, relayClient, onReservation, rng())
    switchClient = createSwitch(relayClient)
    await allFutures(
      startAutorelaySwitch(switchClient, autorelay), switchRelay.start(), other.start()
    )
    defer:
      await allFutures(
        stopAutorelaySwitch(switchClient, autorelay), switchRelay.stop(), other.stop()
      )
    await switchClient.connect(switchRelay)
    await switchClient.connect(other)
    await reserved
    await yieldTurn()
    check:
      autorelay.getAddresses().len > 0
      not autorelay.peerAvailable.isSet()

    proc wakesOn(peerId: PeerId, codec: ProtoCodec): bool =
      switchClient.peerStore[ProtoBook][peerId] = @[codec]
      autorelay.peerAvailable.isSet()

    check:
      not wakesOn(PeerId.random(), RelayV2HopCodec) # not connected
      not wakesOn(other.peerId, RelayV2StopCodec) # no hop server
      not wakesOn(switchRelay.peerId, RelayV2HopCodec) # already a relay
    autorelay.maxNumRelays = 1
    check not wakesOn(other.peerId, RelayV2HopCodec) # no free slot
    autorelay.maxNumRelays = 2
    check wakesOn(other.peerId, RelayV2HopCodec)

  asyncTest "stop removes the ProtoBook handler":
    privateAccess(AutoRelayService)
    privateAccess(PeerStore)
    privateAccess(typeof(PeerStore().books.getOrDefault("")))
    relayClient = RelayClient.new()
    autorelay = AutoRelayService.new(1, relayClient, nil, rng())
    switchClient = createSwitch(relayClient)
    await switchClient.start()
    defer:
      await stopAutorelaySwitch(switchClient, autorelay)

    let protoBook = switchClient.peerStore[ProtoBook]
    protoBook.addHandler(
      proc(peerId: PeerId) {.gcsafe, raises: [].} =
        discard
    )
    let otherHandlers = toSeq(protoBook.changeHandlers)
    for cycle in 1 .. 2:
      checkpoint "cycle " & $cycle
      await autorelay.start(switchClient)
      check protoBook.changeHandlers.len == otherHandlers.len + 1
      await autorelay.stop(switchClient)
      check:
        protoBook.changeHandlers == otherHandlers
        autorelay.onProtoBookHandler.isNil()

  func callbackCount(fut: FutureBase): int =
    # chronos keeps the first callback in `internalCallback`, the rest in `internalCallbacks`
    ord(not fut.internalCallback.function.isNil()) + fut.internalCallbacks.len

  asyncTest "waitReservationOrPeer leaves no callback on a reservation after a wake-up":
    const wakeUps = 3
    let
      reservations = @[newFuture[void](), newFuture[void]()]
      peerAvailable = newAsyncEvent()
    defer:
      await noCancel allFutures(reservations.mapIt(it.cancelAndWait()))

    for i in 0 ..< wakeUps:
      checkpoint "wake-up " & $i
      peerAvailable.fire()
      await waitReservationOrPeer(reservations, peerAvailable)
      peerAvailable.clear()
      check reservations.allIt(not it.finished() and it.callbackCount() == 0)

  asyncTest "waitReservationOrPeer leaves no peerAvailable waiter after a reservation finishes":
    privateAccess(AsyncEvent)
    let
      reservations = @[newFuture[void](), newFuture[void]()]
      peerAvailable = newAsyncEvent()
    defer:
      await noCancel allFutures(reservations.mapIt(it.cancelAndWait()))

    reservations[0].complete()
    await waitReservationOrPeer(reservations, peerAvailable)

    check:
      peerAvailable.waiters.len == 0
      reservations[1].callbackCount() == 0
