# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import net, chronicles, results, sequtils, strutils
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
  ## The IPv4 address in an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), or `ip`.
  if ip.family == IpAddressFamily.IPv6:
    let address = initTAddress(ip, Port(0))
    if address.isV4Mapped():
      return address.toIPv4().toIpAddress()
  ip

proc isGlobalIP*(ip: IpAddress): bool {.raises: [].} =
  ## True for a globally routable unicast address of either family.
  ## An IPv4-mapped IPv6 address has the result of its IPv4 address.
  let unmapped = ip.unmapIPv4()
  if not initTAddress(unmapped, Port(0)).isGlobal():
    return false

  # `isGlobal` accepts the ranges below, but they are not global unicast.
  case unmapped.family
  of IpAddressFamily.IPv4:
    # multicast (224.0.0.0/4) and reserved (240.0.0.0/4)
    (unmapped.address_v4[0] and 0xe0'u8) != 0xe0'u8
  of IpAddressFamily.IPv6:
    let
      b = unmapped.address_v6
      isMulticast = b[0] == 0xff # ff00::/8
      isSiteLocal = b[0] == 0xfe and (b[1] and 0xc0'u8) == 0xc0'u8 # fec0::/10
      is6to4 = b[0] == 0x20 and b[1] == 0x02 # 2002::/16
      # 64:ff9b::/96 and 64:ff9b:1::/48
      isNat64 = b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b
      isIPv4Compatible = b[0 .. 11].allIt(it == 0) # ::/96
    not (isMulticast or isSiteLocal or is6to4 or isNat64 or isIPv4Compatible)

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
