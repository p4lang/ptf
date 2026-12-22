# Copyright 2026 Ishan Raj Singh
# SPDX-License-Identifier: Apache-2.0

import pytest
from scapy.layers.inet import TCP as ScapyTCP

from bf_pktpy.packets import TCP

ALL_FLAGS = 0x1FF


@pytest.mark.parametrize("reserved", [0, 5, 7])
@pytest.mark.parametrize("flags", [0] + [1 << bit for bit in range(9)] + [ALL_FLAGS])
def test_from_hex_keeps_flags(flags, reserved):
    """Parse a TCP header and generate it again, for each of the 9 flags"""
    raw = bytes(ScapyTCP(flags=flags, reserved=reserved, dataofs=5, chksum=0x1234))

    tcp = TCP.from_hex(raw.hex())

    assert tcp.flags == flags
    assert tcp.reserved == reserved
    assert bytes(tcp) == raw
