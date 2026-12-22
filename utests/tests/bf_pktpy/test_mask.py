# Copyright 2026 Ishan Raj Singh
# SPDX-License-Identifier: Apache-2.0

import pytest

from bf_pktpy.packets import ARP, Dot1Q, Ether, GRE, IP, IPv6, TCP, UDP, VXLAN
from ptf.mask import Mask, MaskException


def masked_bits(mask):
    """Return (offset, width) of the masked bits, which must be contiguous."""
    bits = "".join("{:08b}".format(byte) for byte in mask.mask)
    offset, width = bits.index("0"), bits.count("0")
    assert bits[offset : offset + width] == "0" * width
    return offset, width


@pytest.mark.parametrize(
    "pkt, hdr_type, field_name, expected",
    [
        (Ether() / IP() / TCP(), Ether, "dst", (0, 48)),
        (Ether() / IP() / TCP(), Ether, "type", (96, 16)),
        (Ether() / IP() / TCP(), IP, "ihl", (116, 4)),
        (Ether() / IP() / TCP(), IP, "ttl", (176, 8)),
        (Ether() / IP() / TCP() / "data", TCP, "flags", (375, 9)),
        (Ether() / IP() / TCP() / "data", TCP, "chksum", (400, 16)),
        (Ether() / Dot1Q(vlan=5) / IP() / UDP(), Dot1Q, "vlan", (116, 12)),
        (Ether() / Dot1Q(vlan=5) / IP() / UDP(), UDP, "chksum", (352, 16)),
        (Ether() / IPv6() / UDP(), IPv6, "hlim", (168, 8)),
        (Ether() / ARP(), ARP, "psrc", (224, 32)),
        # without its optional fields, and with one of them present
        (Ether() / IP() / GRE() / IP(), GRE, "proto", (288, 16)),
        (Ether() / IP() / GRE(key_present=1, key=9) / IP(), GRE, "key", (304, 32)),
        # the first of two headers of the same type
        (Ether() / IP() / UDP() / VXLAN() / Ether() / IP(), VXLAN, "vni", (368, 24)),
        (Ether() / IP() / UDP() / VXLAN() / Ether() / IP(), IP, "ttl", (176, 8)),
    ],
)
def test_mask_covers_only_the_field(pkt, hdr_type, field_name, expected):
    mask = Mask(pkt)
    mask.set_do_not_care_packet(hdr_type, field_name)
    assert masked_bits(mask) == expected


def test_set_do_not_care_packet():
    pkt = Ether(dst="00:22:22:22:22:22") / IP() / UDP()
    other = Ether(dst="00:11:11:11:11:11") / IP() / UDP()

    mask = Mask(pkt)
    assert not mask.pkt_match(other)
    mask.set_do_not_care_packet(Ether, "dst")
    assert mask.pkt_match(other)


def test_set_care_packet():
    pkt = IP(src="1.1.1.1") / UDP()
    other = IP(src="2.2.2.2") / UDP()

    mask = Mask(pkt, dont_care_all=True)
    assert mask.pkt_match(other)
    mask.set_care_packet(IP, "src")
    assert not mask.pkt_match(other)


@pytest.mark.parametrize(
    "hdr_type, field_name",
    [
        (UDP, "sport"),  # no such header in the packet
        (IP, "not_existing_field"),
        (GRE, "key"),  # optional, and not present here
    ],
)
def test_missing_header_or_field(hdr_type, field_name):
    mask = Mask(Ether() / IP() / GRE() / IP() / TCP())
    with pytest.raises(MaskException):
        mask.set_do_not_care_packet(hdr_type, field_name)
    assert not mask.is_valid()
