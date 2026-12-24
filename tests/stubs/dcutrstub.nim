# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/sequtils
import chronos, results
import ../../libp2p/[builders, crypto/crypto, multiaddress, peerstore, switch, wire]
import ../../libp2p/protocols/protocol
import ../../libp2p/protocols/connectivity/dcutr/core
import ../../libp2p/protocols/connectivity/relay/[client, relay]
import ../tools/[crypto, futures, multiaddress, switch_builder]
import ./switchstub

const BelowDefaultTimeouts* = 10.seconds
  ## Shorter than the default time limits of DCUtR. A test of a configured limit has this
  ## timeout, so that it fails when the default limit applies.

type
  RelayNetwork* = object
    ## Two peers with a reservation on `relay`. In most tests, `public` connects there to
    ## `private`, so `private` is the peer that starts the hole punch.
    relay*: Switch
    private*, public*: SwitchStub

  TestMuxer* {.pure.} = enum
    Mplex
    Yamux

  DialBehavior* {.pure.} = enum
    Real
    Fail
    Hold
      ## The dial stays open until a cancel, as a QUIC hole punch, or until `failHeld`.

  DialLog* = ref object
    dialed*: seq[seq[MultiAddress]] ## The addresses of each dial.
    held*: int ## The dials that are open now.
    holding*: AsyncEvent ## Set while a dial is open.
    failHeld*: AsyncEvent ## Makes the open dials fail.

  ReceiverStub* = ref object of LPProtocol ## A DCUtR receiver that dials nothing.
    connectMsg*: DcutrMsg
    connected*: AsyncEvent ## The Connect message came.
    synced*: AsyncEvent ## The Sync message came.
    ended*: AsyncEvent ## The initiator ended the stream.
    endError*: ref LPError

proc relayedSwitch(
    relay: Relay, key: Opt[PrivateKey], maxConnsPerPeer: int, muxer: TestMuxer
): Switch {.raises: [LPError].} =
  let builder =
    case muxer
    of TestMuxer.Mplex:
      makeStandardSwitchBuilder(TcpAutoAddress)
    of TestMuxer.Yamux:
      SwitchBuilder
        .new()
        .withRng(rng())
        .withNoise()
        .withAddress(TcpAutoAddress)
        .withTcpTransport()
        .withYamux()
  builder
    .withPrivateKey(key)
    .withMaxConnsPerPeer(maxConnsPerPeer)
    .withCircuitRelay(relay)
    .build()

proc start*(
    T: typedesc[RelayNetwork],
    privateKey = Opt.none(PrivateKey),
    publicKey = Opt.none(PrivateKey),
    maxConnsPerPeer = 3,
    muxer = TestMuxer.Mplex,
): Future[T] {.async.} =
  let
    privateClient = RelayClient.new()
    publicClient = RelayClient.new()
    net = T(
      relay: relayedSwitch(Relay.new(), Opt.none(PrivateKey), maxConnsPerPeer, muxer),
      private:
        SwitchStub.new(relayedSwitch(privateClient, privateKey, maxConnsPerPeer, muxer)),
      public:
        SwitchStub.new(relayedSwitch(publicClient, publicKey, maxConnsPerPeer, muxer)),
    )
  await allFuturesRaising(net.relay.start(), net.private.start(), net.public.start())
  for (switch, client) in [(net.private, privateClient), (net.public, publicClient)]:
    await switch.connect(net.relay.peerId, net.relay.peerAddrs)
    discard await client.reserve(net.relay.peerId, net.relay.peerAddrs)
  net

proc stop*(net: RelayNetwork) {.async.} =
  await allFuturesRaising(net.private.stop(), net.public.stop(), net.relay.stop())

proc connectOverRelay*(net: RelayNetwork, source, target: SwitchStub) {.async.} =
  ## Opens a relayed connection from `source` to `target`, also when one is open.
  let circuit =
    ma($net.relay.peerAddrs[0] & "/p2p/" & $net.relay.peerId & "/p2p-circuit")
  await source.switch.connect(target.peerId, @[circuit], reuseConnection = false)

proc connectOverRelay*(net: RelayNetwork) {.async.} =
  ## Opens a relayed connection from `public` to `private`.
  await net.connectOverRelay(net.public, net.private)

proc connectDirectly*(net: RelayNetwork) {.async.} =
  ## Opens a direct connection from `public` to `private`.
  await net.public.switch.connect(
    net.private.peerId, net.private.peerAddrs, reuseConnection = false
  )

proc openConns*(net: RelayNetwork): tuple[relayed, direct: int] =
  ## The open connections between `private` and `public`, as `private` sees them.
  let
    muxers = net.private.connManager.getConnections(net.public.peerId).valueOr(@[])
    conns = muxers.mapIt(it.connection).filterIt(not it.closed)
    relayed = conns.countIt(it.isRelayed())
  (relayed, conns.len - relayed)

proc startPunch*(
    initiator, receiver: SwitchStub, addrs: seq[MultiAddress]
): Future[Stream] {.async.} =
  ## Sends the Connect message of a hole punch.
  let stream = await initiator.dial(receiver.peerId, DcutrCodec)
  await stream.send(MsgType.Connect, addrs)
  stream

proc startPunch*(initiator, receiver: SwitchStub): Future[Stream] =
  ## Sends the Connect message of a hole punch, with the addresses of `initiator`.
  initiator.startPunch(receiver, initiator.peerAddrs)

proc waitDirectIdentified*(net: RelayNetwork) {.async.} =
  ## Waits until `private` identified `public` over a direct connection. A stop before
  ## that can leave the stream of Identify open.
  while net.private.peerStore[LastSeenBook][net.public.peerId]
      .valueOr(ma("/p2p-circuit"))
      .isCircuitRelayMA()
  :
    await sleepAsync(10.milliseconds) #nolint

proc stubDials*(
    switch: SwitchStub, plain = DialBehavior.Fail, coordinated = DialBehavior.Fail
): DialLog {.discardable.} =
  ## `coordinated` applies to the dials of a hole punch, and `plain` to the other ones.
  let log = DialLog(holding: newAsyncEvent(), failHeld: newAsyncEvent())
  switch.connectStub = proc(
      self: SwitchStub,
      peerId: PeerId,
      addrs: seq[MultiAddress],
      forceDial = false,
      reuseConnection = true,
      dir = Direction.Out,
      bypassBackoff = false,
  ): Future[void] {.async: (raises: [DialFailedError, CancelledError]).} =
    log.dialed.add(addrs)
    case (if bypassBackoff: coordinated else: plain)
    of DialBehavior.Real:
      await self.switch.connect(
        peerId, addrs, forceDial, reuseConnection, dir, bypassBackoff
      )
    of DialBehavior.Fail:
      raise newException(DialFailedError, "the test stops this dial")
    of DialBehavior.Hold:
      log.held.inc()
      log.holding.fire()
      defer:
        log.held.dec()
        if log.held == 0:
          log.holding.clear()
      await log.failHeld.wait()
      raise newException(DialFailedError, "the test stops this dial")
  log

proc new*(
    T: typedesc[ReceiverStub], answer = Opt.none(seq[MultiAddress])
): T {.raises: [].} =
  ## With no `answer`, the receiver reads the Connect message and then stays silent.
  let self = T(
    codecs: @[DcutrCodec],
    connected: newAsyncEvent(),
    synced: newAsyncEvent(),
    ended: newAsyncEvent(),
  )
  self.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    try:
      self.connectMsg = await stream.receive(MsgType.Connect)
      self.connected.fire()
      if answer.isSome():
        await stream.send(MsgType.Connect, answer.get())
        discard await stream.receive(MsgType.Sync)
        self.synced.fire()
      discard await stream.readLp(1024)
    except LPError as e:
      self.endError = e
    self.ended.fire()
  self

proc mountStarted*(switch: Switch, protocol: LPProtocol) {.async.} =
  await protocol.start()
  switch.mount(protocol)
