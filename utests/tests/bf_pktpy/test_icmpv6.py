# Copyright 2026 Ishan Raj Singh
# SPDX-License-Identifier: Apache-2.0

import pytest
from scapy.layers.inet6 import in6_chksum
from scapy.layers.inet6 import IPv6 as ScapyIPv6

from bf_pktpy.packets import Ether, ICMPv6Unknown, IPv6

IPV6_HDR_LEN = 40
SRC = "2001:db8::1"
DST = "2001:db8::2"


def icmpv6_chksum(ipv6_bytes):
    return int.from_bytes(ipv6_bytes[IPV6_HDR_LEN + 2 : IPV6_HDR_LEN + 4], "big")


def expected_chksum(ipv6_bytes):
    """Let scapy calculate the checksum of the same bytes"""
    icmpv6 = bytearray(ipv6_bytes[IPV6_HDR_LEN:])
    icmpv6[2:4] = b"\x00\x00"
    return in6_chksum(58, ScapyIPv6(ipv6_bytes[:IPV6_HDR_LEN]), bytes(icmpv6))


@pytest.mark.parametrize("type_, code", [(8, 0), (128, 0), (135, 0), (1, 4)])
@pytest.mark.parametrize(
    "payload",
    [b"", b"x", b"abcd", bytes(range(101))],
    ids=["empty", "odd", "even", "long"],
)
def test_chksum_matches_scapy(type_, code, payload):
    pkt = IPv6(src=SRC, dst=DST) / ICMPv6Unknown(type=type_, code=code)
    if payload:
        pkt = pkt / payload
    raw = bytes(pkt)

    assert icmpv6_chksum(raw) == expected_chksum(raw)


def test_chksum_follows_later_changes():
    pkt = Ether() / IPv6(src=SRC, dst=DST) / ICMPv6Unknown(type=128) / b"abcd"
    before = icmpv6_chksum(bytes(pkt[IPv6]))

    pkt[IPv6].dst = "2001:db8::3"
    pkt[ICMPv6Unknown].type = 129
    raw = bytes(pkt[IPv6])

    assert icmpv6_chksum(raw) != before
    assert icmpv6_chksum(raw) == expected_chksum(raw)


@pytest.mark.parametrize("chksum", [0x1234, 0])
def test_chksum_given_by_user_is_kept(chksum):
    pkt = IPv6(src=SRC, dst=DST) / ICMPv6Unknown(chksum=chksum) / b"abcd"

    assert icmpv6_chksum(bytes(pkt)) == chksum


def test_chksum_assigned_by_user_is_kept():
    pkt = IPv6(src=SRC, dst=DST) / ICMPv6Unknown() / b"abcd"
    pkt[ICMPv6Unknown].chksum = 0x1234

    assert icmpv6_chksum(bytes(pkt)) == 0x1234
