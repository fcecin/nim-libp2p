# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/sequtils
import chronos, results
import ../../libp2p/multiaddress

type StallServer* = ref object
  ## A remote that accepts and never speaks: the dialer blocks in the handshake.
  server: StreamServer
  accepted: seq[StreamTransport]
  address*: MultiAddress

proc startStallServer*(): StallServer =
  let stall = StallServer()

  proc acceptAndStall(
      server: StreamServer, client: StreamTransport
  ) {.async: (raises: []).} =
    stall.accepted.add(client)

  stall.server =
    createStreamServer(initTAddress("127.0.0.1:0"), acceptAndStall, {ReuseAddr})
  stall.server.start()
  # `local` carries the address the socket really bound, port 0 resolved.
  stall.address = MultiAddress.init(stall.server.local).tryGet()
  stall

proc waitAccepted*(stall: StallServer) {.async: (raises: [CancelledError]).} =
  ## Wait for the accept: a fixed delay races the next dial on a slow runner.
  while stall.accepted.len == 0:
    await sleepAsync(10.milliseconds)

proc waitClosed*(stall: StallServer) {.async: (raises: [CancelledError]).} =
  ## Wait for the dialer to close the first accepted connection.
  await stall.waitAccepted()
  try:
    discard await stall.accepted[0].read()
  except TransportError:
    # A reset from the dialer also closes the connection.
    discard

proc stop*(stall: StallServer) {.async: (raises: []).} =
  # `stop2` over `stop`: the raising variant would break `raises: []` here.
  stall.server.stop2().isOkOr:
    raiseAssert "stall server stop failed"
  await stall.server.closeWait()
  await noCancel allFutures(stall.accepted.mapIt(it.closeWait()))

type QuicStallServer* = ref object
  ## A QUIC remote that never answers: the dialer blocks in the handshake.
  socket: DatagramTransport
  contacted: AsyncEvent
  dialers*: seq[TransportAddress] ## the source address of each packet
  address*: MultiAddress

proc startQuicStallServer*(): QuicStallServer =
  let stall = QuicStallServer(contacted: newAsyncEvent())

  proc recordAndStall(
      socket: DatagramTransport, dialer: TransportAddress
  ) {.async: (raises: []).} =
    stall.dialers.add(dialer)
    stall.contacted.fire()

  stall.socket =
    newDatagramTransport(recordAndStall, local = initTAddress("127.0.0.1:0"))
  let port = stall.socket.localAddress().port
  stall.address = MultiAddress.init("/ip4/127.0.0.1/udp/" & $port & "/quic-v1").tryGet()
  stall

proc waitContacted*(stall: QuicStallServer) {.async: (raises: [CancelledError]).} =
  ## Wait for the first packet of a dial.
  await stall.contacted.wait()

proc stop*(stall: QuicStallServer) {.async: (raises: []).} =
  await stall.socket.closeWait()
