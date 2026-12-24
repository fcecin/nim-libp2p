# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import std/sequtils
import results
import chronos
import
  ../../protocol,
  ../../../switch,
  ../../../multiaddress,
  ../../../multicodec,
  ../../../peerid,
  ../relay/relay,
  ./types

proc hasEnoughIncomingSlots*(switch: Switch, dialBacks: Positive = 1): bool =
  ## True when `dialBacks` peers can dial us back at the same time.
  # a margin, because a peer can connect to us while we wait for the dial back
  switch.connManager.availableSlots(In) > dialBacks

proc hasIncomingConn*(switch: Switch, peerId: PeerId): bool =
  not switch.connManager.selectMuxer(peerId, In).isNil()

proc connections(switch: Switch, peerId: PeerId): seq[RawConn] =
  let muxers = switch.connManager.getConnections(peerId).valueOr:
    return @[]
  muxers.mapIt(it.connection)

proc hasRelayedConn*(switch: Switch, peerId: PeerId): bool =
  ## True when any open connection to ``peerId`` goes through a circuit relay.
  switch.connections(peerId).anyIt(it.isRelayed())

func isQuic(address: MultiAddress): bool =
  QUIC_V1.matchPartial(address) or QUIC.matchPartial(address)

func tcpPorts(addrs: openArray[MultiAddress]): seq[MultiAddress] =
  ## The ``/tcp/<port>`` part of each address that has one.
  var ports: seq[MultiAddress]
  for address in addrs:
    let port = address.getPart(multiCodec("tcp")).valueOr:
      continue
    ports.add(port)
  ports

proc hasPinhole*(switch: Switch, peerId: PeerId, testAddr: MultiAddress): bool =
  ## True when the NAT can let ``peerId`` in to ``testAddr`` through an open connection.
  ## A NAT lets in the peers that a local port already sends packets to.
  ## QUIC dials from its listen port. TCP does so while this node is not reachable.
  let localAddrs =
    switch.connections(peerId).filterIt(it.localAddr.isSome()).mapIt(it.localAddr.get())
  if testAddr.isQuic():
    return localAddrs.anyIt(it.isQuic())
  if tcpPorts([testAddr]).len == 0:
    return false
  let listenPorts = tcpPorts(switch.addressManager.boundAddrs)
  tcpPorts(localAddrs).anyIt(it in listenPorts)

proc toUnmapped(ip: IpAddress): TransportAddress =
  ## Changes ``::ffff:a.b.c.d``, which is an IPv4 address in IPv6 form, to IPv4.
  let address = initTAddress(ip, Port(0))
  if address.isV4Mapped():
    address.toIPv4()
  else:
    address

proc hasPublicRemoteIp(conn: RawConn): bool =
  let remoteAddr = conn.observedAddr.valueOr:
    return false
  let remoteIp = remoteAddr.getIp().valueOr:
    return false
  remoteIp.toUnmapped().isGlobal()

proc isInLocalNetwork*(switch: Switch, peerId: PeerId): bool =
  ## True when this node dialed ``peerId`` at an address without a public IP.
  ## Such a peer can be behind the same NAT as this node. So its dial back does not
  ## show if the peers on the Internet can dial this node.
  ## An inbound connection shows nothing, because a proxy on this host can hide the
  ## public address of the peer. The port forwarding of Docker is an example.
  if switch.addressManager.boundAddrs.getIPs().allIt(it.toUnmapped().isLoopback()):
    return false # all the peers of this node are on the same host

  switch.connections(peerId).anyIt(
    it.dir == Direction.Out and not it.hasPublicRemoteIp()
  )

proc asNetworkReachability*(self: DialResponse): NetworkReachability =
  if self.status in [EInternalError, ERequestRejected, EDialRefused]:
    return Unknown

  # if got here it means a dial was attempted
  let dialStatus = self.dialStatus.valueOr:
    return Unknown
  if dialStatus == Unused:
    return Unknown
  if dialStatus == EDialError:
    return NotReachable
  if dialStatus == EDialBackError:
    return NotReachable
  return Reachable

proc asAutonatV2Response*(
    self: DialResponse, testAddrs: seq[MultiAddress]
): AutonatV2Response =
  var response =
    AutonatV2Response(reachability: self.asNetworkReachability(), dialResp: self)
  self.addrIdx.ifValue(addrIdx):
    if addrIdx.uint64 < testAddrs.len.uint64:
      response.addrs = Opt.some(testAddrs[addrIdx.int])
  return response
