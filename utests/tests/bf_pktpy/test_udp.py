# Copyright 2026 Ishan Raj Singh
# SPDX-License-Identifier: Apache-2.0

import pytest

from bf_pktpy.packets import BFD, BOOTP, MPLS, UDP, VXLAN

# The ports UDP gets from the next header, 53 is the default of UDP itself
DEFAULT_PORTS = [
    (BFD, 3784, 3784),
    (BOOTP, 68, 67),
    (MPLS, 53, 6635),
    (VXLAN, 4789, 4789),
]


@pytest.mark.parametrize("header, sport, dport", DEFAULT_PORTS)
def test_next_header_sets_default_ports(header, sport, dport):
    pkt = UDP() / header()

    assert (pkt.sport, pkt.dport) == (sport, dport)


@pytest.mark.parametrize("header, sport, dport", DEFAULT_PORTS)
def test_ports_given_by_user_are_kept(header, sport, dport):
    pkt = UDP(sport=1234, dport=5678) / header()
    assert (pkt.sport, pkt.dport) == (1234, 5678)
    assert bytes(pkt)[:4] == bytes.fromhex("04d2162e")

    pkt = UDP(dport=5678) / header()
    assert (pkt.sport, pkt.dport) == (sport, 5678)

    pkt = UDP(sport=1234) / header()
    assert (pkt.sport, pkt.dport) == (1234, dport)
