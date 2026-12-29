# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import net, chronicles, results, strutils
import chronos

import ../multiaddress, ../multicodec

const
  IpAddrNoSourceCause = "could not determine a source IP address"
  IpAddrNoRoutableCause = "no globally routable source IP address found"

logScope:
  topics = "libp2p ip-address"

const RouteProbes = [parseIpAddress("8.8.8.8"), parseIpAddress("2001:4860:4860::8888")]

proc isIPv4*(ip: IpAddress): bool =
  ip.family == IpAddressFamily.IPv4

proc isIPv6*(ip: IpAddress): bool =
  ip.family == IpAddressFamily.IPv6

func unmapIPv4*(ip: IpAddress): IpAddress =
  ## The IPv4 address inside an IPv4-mapped IPv6 one, e.g. `::ffff:1.2.3.4`.
  ## Each other address stays the same.
  let address = initTAddress(ip, Port(0))
  if address.isV4Mapped():
    address.toIPv4().toIpAddress()
  else:
    ip

func isMulticastOrReserved(ip: array[4, uint8]): bool =
  ## Multicast is 224.0.0.0/4, and 240.0.0.0/4 is reserved.
  (ip[0] and 0xe0'u8) == 0xe0'u8

func isSpecialPurpose(ip: array[16, uint8]): bool =
  ## The IPv6 ranges without a global host which chronos reports as global.
  let
    multicast = ip[0] == 0xff'u8 # ff00::/8
    siteLocal = ip[0] == 0xfe'u8 and (ip[1] and 0xc0'u8) == 0xc0'u8 # fec0::/10
    sixToFour = ip[0] == 0x20'u8 and ip[1] == 0x02'u8 # 2002::/16
    # 64:ff9b::/96 and 64:ff9b:1::/48
    nat64 = ip[0 .. 3] == [0x00'u8, 0x64, 0xff, 0x9b]
    ipv4Compatible = ip[0 .. 11] == default(array[12, uint8]) # ::/96
    # RFC 2765 IPv4-translated (::ffff:0:0:0/96)
    ipv4Translated = ip[0 .. 11] == [0x00'u8, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0]
  multicast or siteLocal or sixToFour or nat64 or ipv4Compatible or ipv4Translated

func isGlobalIP*(ip: IpAddress): bool {.raises: [].} =
  ## True for a globally routable address of either family.
  ## An IPv4-mapped IPv6 address gets the answer of its IPv4 address.
  let unmapped = ip.unmapIPv4()
  if not initTAddress(unmapped, Port(0)).isGlobal():
    return false
  case unmapped.family
  of IpAddressFamily.IPv4:
    not unmapped.address_v4.isMulticastOrReserved()
  of IpAddressFamily.IPv6:
    not unmapped.address_v6.isSpecialPurpose()

func networkGroup*(ip: IpAddress): string =
  ## What casts one vote, as in go-libp2p.
  ## It is one IPv4 address, or one IPv6 /56, because one host can hold a full /56.
  let host = ip.unmapIPv4()
  case host.family
  of IpAddressFamily.IPv4:
    "ip4/" & $host.address_v4
  of IpAddressFamily.IPv6:
    "ip6/" & $host.address_v6[0 .. 6]

proc primaryIPAddrTo(probe: IpAddress): Result[IpAddress, string] {.raises: [].} =
  ## Source address the routing table picks for ``probe``. No traffic is sent.
  try:
    ok(getPrimaryIPAddr(probe))
  except CatchableError as e:
    err(e)
  except Defect as e:
    raise e
  except Exception as e: # on windows getPrimaryIPAddr has untracked effects
    err(e.msg)

func firstGlobalIP*(candidates: openArray[IpAddress]): Opt[IpAddress] =
  for ip in candidates:
    if ip.isGlobalIP():
      return Opt.some(ip)
  Opt.none(IpAddress)

proc getPublicIPAddress*(): Result[IpAddress, string] {.raises: [].} =
  ## Public address of the host, IPv4 first. A v6-only host reaches the v6 probe only.
  var candidates: seq[IpAddress]
  var failures: seq[string]
  for probe in RouteProbes:
    let ip = primaryIPAddrTo(probe).valueOr:
      failures.add($probe & ": " & error)
      continue
    candidates.add(ip)

  let address = firstGlobalIP(candidates)

  debug "Public IP address lookup finished",
    probes = RouteProbes.len,
    resolved = candidates.len,
    failed = RouteProbes.len - candidates.len,
    address

  let globalIp = address.valueOr:
    if candidates.len == 0:
      return err(failures.join("; "), IpAddrNoSourceCause)
    return err(failures.join("; "), IpAddrNoRoutableCause)
  ok(globalIp)

func ipAddrMatches*(lookup: MultiAddress, addrs: openArray[MultiAddress]): bool =
  ## Returns true when the ip4 or ip6 component of ``lookup`` equals that of any addr

  let lookupIp = lookup.getPart(multiCodec("ip4")).valueOr:
    lookup.getPart(multiCodec("ip6")).valueOr:
      return false

  for ma in addrs:
    ma[0].ifValue(ipAddr):
      if ipAddr == lookupIp:
        return true
  false

proc ipSupport*(addrs: seq[MultiAddress]): (bool, bool) =
  ## Returns ipv4 and ipv6 support status of a list of MultiAddresses

  var ipv4 = false
  var ipv6 = false

  for ma in addrs:
    ma[0].ifValue(addrIp):
      if IP4.match(addrIp):
        ipv4 = true
      elif IP6.match(addrIp):
        ipv6 = true

  (ipv4, ipv6)
