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
  ## Changes ``::ffff:a.b.c.d``, which is an IPv4 address in IPv6 form, to IPv4.
  if ip.family == IpAddressFamily.IPv4:
    return ip
  const MappedPrefix = [0'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
  for i, b in MappedPrefix:
    if ip.address_v6[i] != b:
      return ip
  var unmapped = IpAddress(family: IpAddressFamily.IPv4)
  for i in 0 ..< unmapped.address_v4.len:
    unmapped.address_v4[i] = ip.address_v6[MappedPrefix.len + i]
  unmapped

func isReservedIPv4(ip: array[4, uint8]): bool =
  ## Multicast ``224.0.0.0/4`` and reserved ``240.0.0.0/4``.
  ip[0] >= 224

func isReservedIPv6(ip: array[16, uint8]): bool =
  ## Multicast, site-local, 6to4, NAT64 and IPv4-compatible addresses.
  ## The last three contain an IPv4 address, which can be a private one.
  const
    Nat64Prefix = [0'u8, 0x64, 0xff, 0x9b]
    CompatiblePrefix = default(array[12, uint8])
  ip[0] == 0xff or # ff00::/8
  (ip[0] == 0xfe and (ip[1] and 0xc0) == 0xc0) or # fec0::/10
  (ip[0] == 0x20 and ip[1] == 0x02) or # 2002::/16
  ip.toOpenArray(0, 3) == Nat64Prefix or # 64:ff9b::/96 and 64:ff9b:1::/48
  ip.toOpenArray(0, 11) == CompatiblePrefix # ::/96

proc isGlobalIP*(ip: IpAddress): bool {.raises: [].} =
  ## Globally routable address of either family, so an IPv6 ULA is not global.
  ## An IPv4 address in IPv6 form gets the result of the IPv4 address.
  let unmapped = ip.unmapIPv4()
  let reserved =
    case unmapped.family
    of IpAddressFamily.IPv4:
      unmapped.address_v4.isReservedIPv4()
    of IpAddressFamily.IPv6:
      unmapped.address_v6.isReservedIPv6()
  not reserved and initTAddress(unmapped, Port(0)).isGlobal()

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
