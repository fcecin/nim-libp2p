# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, net
import ../../../libp2p/[multiaddress, utils/ipaddr, wire]
import ../../tools/[unittest, multiaddress]

suite "IpAddr Utils":
  teardown:
    checkTrackers()

  test "ipAddrMatches":
    # same ip address
    check ipAddrMatches(ma("/ip4/127.0.0.1/tcp/4041"), @[ma("/ip4/127.0.0.1/tcp/4040")])
    # different ip address
    check not ipAddrMatches(
      ma("/ip4/127.0.0.2/tcp/4041"), @[ma("/ip4/127.0.0.1/tcp/4040")]
    )
    # same ipv6 address
    check ipAddrMatches(
      ma("/ip6/2001:db8::1/tcp/4041"), @[ma("/ip6/2001:db8::1/tcp/4040")]
    )
    # different ipv6 address
    check not ipAddrMatches(
      ma("/ip6/2001:db8::2/tcp/4041"), @[ma("/ip6/2001:db8::1/tcp/4040")]
    )
    # different family
    check not ipAddrMatches(ma("/ip6/::1/tcp/4041"), @[ma("/ip4/127.0.0.1/tcp/4040")])

  test "ipSupport":
    check ipSupport(@[ma("/ip4/127.0.0.1/tcp/4040")]) == (true, false)
    check ipSupport(@[ma("/ip6/::1/tcp/4040")]) == (false, true)
    check ipSupport(@[ma("/ip6/::1/tcp/4040"), ma("/ip4/127.0.0.1/tcp/4040")]) ==
      (true, true)
    check ipSupport(@[ma("/dns4/example.com/tcp/4040")]) == (false, false)

  test "isGlobalIP accepts a public address of either family":
    check isGlobalIP(parseIpAddress("1.1.1.1"))
    check isGlobalIP(parseIpAddress("8.8.8.8"))
    check isGlobalIP(parseIpAddress("172.15.0.1"))
    check isGlobalIP(parseIpAddress("172.32.0.1"))
    check isGlobalIP(parseIpAddress("185.199.108.153"))
    check isGlobalIP(parseIpAddress("2606:4700::1111"))
    check isGlobalIP(parseIpAddress("2a00:1450:4001:800::200e"))

  test "isGlobalIP rejects a non-global address of either family":
    check not isGlobalIP(parseIpAddress("192.168.1.100"))
    check not isGlobalIP(parseIpAddress("10.0.0.25"))
    check not isGlobalIP(parseIpAddress("172.16.0.1"))
    check not isGlobalIP(parseIpAddress("172.31.200.8"))
    check not isGlobalIP(parseIpAddress("127.0.0.1"))
    check not isGlobalIP(parseIpAddress("169.254.12.34"))
    # CGNAT (100.64.0.0/10)
    check not isGlobalIP(parseIpAddress("100.64.0.1"))
    # IPv4-mapped IPv6 loopback
    check not isGlobalIP(parseIpAddress("::ffff:127.0.0.1"))
    # documentation (2001:db8::/32)
    check not isGlobalIP(parseIpAddress("2001:db8::1"))
    # ULA (fc00::/7)
    check not isGlobalIP(parseIpAddress("fd00::1"))
    # link-local (fe80::/10)
    check not isGlobalIP(parseIpAddress("fe80::1"))
    check not isGlobalIP(parseIpAddress("::1"))
    check not isGlobalIP(parseIpAddress("::"))

  test "unmapIPv4 changes only an IPv4-mapped IPv6 address":
    check unmapIPv4(parseIpAddress("::ffff:8.8.8.8")) == parseIpAddress("8.8.8.8")
    for text in ["8.8.8.8", "2606:4700::1111", "::8.8.8.8", "::"]:
      checkpoint text
      check unmapIPv4(parseIpAddress(text)) == parseIpAddress(text)

  test "isGlobalIP and isGlobalMA examine the IPv4 address in a mapped address":
    for (ip, isGlobal) in [("::ffff:8.8.8.8", true), ("::ffff:10.0.0.1", false)]:
      checkpoint ip
      check:
        isGlobalIP(parseIpAddress(ip)) == isGlobal
        isGlobalMA(ma("/ip6/" & ip & "/tcp/4001")) == isGlobal

  test "isGlobalIP and isGlobalMA reject ranges that are not global unicast":
    for ip in ["224.0.0.1", "239.255.255.255", "240.0.0.1"]:
      checkpoint ip
      check:
        not isGlobalIP(parseIpAddress(ip))
        not isGlobalMA(ma("/ip4/" & ip & "/tcp/4001"))
    for ip in [
      "ff02::1", "ff0e::1", "fec0::1", "2002:0808:0808::1", "64:ff9b::8.8.8.8",
      "64:ff9b:1::1", "::8.8.8.8",
    ]:
      checkpoint ip
      check:
        not isGlobalIP(parseIpAddress(ip))
        not isGlobalMA(ma("/ip6/" & ip & "/tcp/4001"))
    # 223.0.0.0/8 is the last unicast block before multicast.
    check isGlobalIP(parseIpAddress("223.5.5.5"))

  test "isGlobalMA is false for a unix address":
    check not isGlobalMA(ma("/unix/foo"))

  test "isGlobalIP rejects the special ranges and accepts their neighbours":
    for (ip, expected) in [
      # IPv4 multicast (224.0.0.0/4) and reserved (240.0.0.0/4)
      ("223.255.255.254", true),
      ("224.0.0.1", false),
      ("239.255.255.255", false),
      ("240.0.0.1", false),
      ("255.255.255.255", false),
      # IPv6 multicast (ff00::/8)
      ("ff02::1", false),
      ("ff0e::1", false),
      # deprecated site-local (fec0::/10)
      ("fec0::1", false),
      ("feff::1", false),
      # 6to4 (2002::/16)
      ("2002::1", false),
      ("2002:808:808::1", false),
      ("2003::1", true),
      # NAT64 (64:ff9b::/96 and 64:ff9b:1::/48)
      ("64:ff9b::1.2.3.4", false),
      ("64:ff9b:1::1", false),
      # deprecated IPv4-compatible (::/96)
      ("::1.2.3.4", false),
      # RFC 2765 IPv4-translated (::ffff:0:0:0/96)
      ("::ffff:0:127.0.0.1", false),
      ("::ffff:0:10.0.0.1", false),
      ("::ffff:0:8.8.8.8", false),
    ]:
      checkpoint(ip)
      check isGlobalIP(parseIpAddress(ip)) == expected

  test "isGlobalIP gives a mapped address the answer of its IPv4 address":
    for (ip, expected) in [
      ("::ffff:1.2.3.4", true),
      ("::ffff:10.0.0.1", false),
      ("::ffff:100.64.0.1", false),
      ("::ffff:224.0.0.1", false),
      ("::ffff:240.0.0.1", false),
    ]:
      checkpoint(ip)
      check isGlobalIP(parseIpAddress(ip)) == expected

  test "unmapIPv4 gives the address inside a mapped one":
    for (ip, expected) in [
      ("::ffff:1.2.3.4", "1.2.3.4"),
      ("1.2.3.4", "1.2.3.4"),
      ("2606:4700::1111", "2606:4700::1111"),
      # the deprecated IPv4-compatible form is not a mapped address
      ("::1.2.3.4", "::1.2.3.4"),
    ]:
      check unmapIPv4(parseIpAddress(ip)) == parseIpAddress(expected)

  test "networkGroup is one IPv4 address or one IPv6 /56":
    for (first, second, same) in [
      ("1.2.3.4", "1.2.3.4", true),
      ("1.2.3.4", "1.2.3.5", false),
      ("1.2.3.4", "::ffff:1.2.3.4", true),
      ("::ffff:1.2.3.4", "::ffff:1.2.3.5", false),
      ("2606:4700:0:100::1", "2606:4700:0:1ff::2", true),
      ("2606:4700:0:100::1", "2606:4700:0:200::1", false),
    ]:
      check (
        networkGroup(parseIpAddress(first)) == networkGroup(parseIpAddress(second))
      ) == same

  test "firstGlobalIP picks the first global address":
    let
      privateV4 = parseIpAddress("192.168.1.100")
      publicV4 = parseIpAddress("1.1.1.1")
      publicV6 = parseIpAddress("2606:4700::1111")
      linkLocalV6 = parseIpAddress("fe80::1")
    check firstGlobalIP(newSeq[IpAddress]()) == Opt.none(IpAddress)
    check firstGlobalIP([privateV4, linkLocalV6]) == Opt.none(IpAddress)
    check firstGlobalIP([privateV4, publicV6]) == publicV6
    check firstGlobalIP([publicV4, publicV6]) == publicV4

  test "isIPv4, isIPv6":
    let ipv4 = parseIpAddress("1.2.3.4")
    let ipv6 = parseIpAddress("2001:db8::1")
    check ipv4.isIPv4()
    check not ipv4.isIPv6()
    check ipv6.isIPv6()
    check not ipv6.isIPv4()
