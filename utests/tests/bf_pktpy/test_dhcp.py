# Copyright 2026 Keshav Kumar
# SPDX-License-Identifier: Apache-2.0

import pytest

from bf_pktpy.library.specs.templates.dhcp import DHCP
from bf_pktpy.packets import BOOTP, IP, UDP


def test_unknown_option_name_is_rejected():
    with pytest.raises(ValueError, match="Unsupported option"):
        DHCP(options=[("not_a_real_option", "x")])


def test_unknown_bare_option_name_is_rejected():
    with pytest.raises(ValueError, match="Unsupported option"):
        DHCP(options=["not_a_real_option"])


def test_unknown_message_type_is_rejected():
    with pytest.raises(ValueError, match="Unsupported message type"):
        DHCP(options=[("message-type", "bogus_type")])


@pytest.mark.parametrize(
    "options, expected",
    [
        ([("message-type", "discover")], "350101"),
        ([("message-type", "ack")], "350105"),
        (["end"], "ff"),
        (
            [("message-type", "request"), ("requested_addr", "10.0.0.5"), "end"],
            "35010332040a000005ff",
        ),
    ],
)
def test_known_options_are_unchanged(options, expected):
    assert DHCP(options=options).options == expected


@pytest.mark.parametrize(
    "option, expected",
    [
        (("subnet_mask", "255.255.255.0"), "0104ffffff00"),
        (("router", "10.0.0.1"), "03040a000001"),
        (("lease_time", 3600), "330400000e10"),
        (("hostname", "ptf"), "0c03707466"),
        (("hostname", b"ptf"), "0c03707466"),
        (("vendor_class_id", ""), "3c00"),
        (("client_id", "00:01:02:03:04:05"), "3d0701000102030405"),
    ],
)
def test_option_has_code_length_and_value(option, expected):
    assert DHCP(options=[option]).options == expected


def test_bootp_and_dhcp_bytes():
    options = [("message-type", "discover"), ("subnet_mask", "255.0.0.0"), "end"]

    pkt = IP() / UDP() / BOOTP(chaddr=bytes(16)) / DHCP(options=options)

    udp = bytes(pkt[UDP])
    udp_len = int.from_bytes(udp[4:6], "big")
    cookie_and_options = udp[8 + 236 :]
    assert cookie_and_options.hex() == "63825363" + "350101" + "0104ff000000" + "ff"
    assert udp_len == len(udp)


def test_bootp_without_options():
    assert len(bytes(BOOTP(chaddr=bytes(16)))) == 236
