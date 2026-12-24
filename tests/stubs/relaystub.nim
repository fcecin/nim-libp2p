# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

{.push raises: [].}

from std/times import getTime, toUnix
import chronos
import
  ../../libp2p/[
    multiaddress,
    protocols/connectivity/relay/messages,
    protocols/connectivity/relay/relay,
    protocols/connectivity/relay/utils,
    protocols/protocol,
    stream/connection,
  ]

type
  ReservationAddrs* = proc(): seq[MultiAddress] {.gcsafe, raises: [].}

  HopStub* = ref object of LPProtocol
    ## A relay that accepts each RESERVE request and lets the test select the addresses.

proc inOneHour(): uint64 =
  uint64(getTime().toUnix() + 3600)

proc new*(
    T: typedesc[HopStub], addrs: ReservationAddrs, expire: uint64 = inOneHour()
): T =
  let hop = T(codecs: @[RelayV2HopCodec])
  hop.handler = proc(
      stream: Stream, proto: ProtoCodec
  ) {.async: (raises: [CancelledError]).} =
    defer:
      await stream.close()
    try:
      discard await stream.readLp(RelayMsgSize)
      let reply = HopMessage(
        msgType: Opt.some(HopMessageType.Status),
        reservation: Opt.some(Reservation(expire: Opt.some(expire), addrs: addrs())),
        status: Opt.some(StatusV2.Ok),
      )
      await stream.writeLp(encode(reply))
    except LPStreamError:
      discard # the client closed the stream
  hop
