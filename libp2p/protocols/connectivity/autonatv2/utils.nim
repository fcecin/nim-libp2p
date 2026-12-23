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
  ../../../utils/ipaddr,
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

proc hasAnyPinhole*(switch: Switch, peerId: PeerId): bool =
  ## True when the NAT can let ``peerId`` dial back through any open connection.
  ## QUIC dials from its listen port. TCP does so while this node is not reachable.
  let localAddrs =
    switch.connections(peerId).filterIt(it.localAddr.isSome()).mapIt(it.localAddr.get())
  if localAddrs.anyIt(it.isQuic()):
    return true
  let listenPorts = tcpPorts(switch.addressManager.boundAddrs)
  tcpPorts(localAddrs).anyIt(it in listenPorts)

proc remoteIp*(conn: RawConn): Opt[IpAddress] =
  ## The IP that this connection shows for the peer.
  ## Returns none for a transport without an IP address.
  let remoteAddr = conn.observedAddr.valueOr:
    return Opt.none(IpAddress)
  let ip = remoteAddr.getIp().valueOr:
    return Opt.none(IpAddress)
  Opt.some(ip)

proc isLoopbackOnly(switch: Switch): bool =
  ## True when the switch listens only on loopback IP addresses.
  let boundIps = switch.addressManager.boundAddrs.getIPs()
  boundIps.len > 0 and boundIps.allIt(
    initTAddress(it.unmapIPv4(), Port(0)).isLoopback()
  )

proc voterGroup*(switch: Switch, peerId: PeerId): string =
  ## The public IP group of ``peerId``, or a per-peer group without a public IP.
  for conn in switch.connections(peerId):
    conn.remoteIp().ifValue(ip):
      if ip.isGlobalIP():
        return ip.networkGroup()
  "peer/" & $peerId

proc isInLocalNetwork*(switch: Switch, peerId: PeerId): bool =
  ## True when this node dialed ``peerId`` at an address without a public IP.
  ## Such a peer can be behind the same NAT as this node. So its dial back does not
  ## show if the peers on the Internet can dial this node.
  ## An inbound connection shows nothing, because a proxy on this host can hide the
  ## public address of the peer. The port forwarding of Docker is an example.
  if switch.isLoopbackOnly():
    return false # all the peers of this node are on the same host

  let hasBoundIps = switch.addressManager.boundAddrs.getIPs().len > 0
  for conn in switch.connections(peerId):
    if conn.dir != Direction.Out:
      continue
    let ip = conn.remoteIp().valueOr:
      if hasBoundIps:
        return true
      continue # neither side has an IP, so there is no local IP network
    if not ip.isGlobalIP():
      return true
  false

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
