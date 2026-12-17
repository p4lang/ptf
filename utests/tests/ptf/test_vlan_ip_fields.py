# Copyright 2026 Anant Kumar
# SPDX-License-Identifier: Apache-2.0

import pytest
from scapy.layers.inet import IP, IPOption_NOP

import ptf.testutils

IPV4_BUILDERS_WITH_VLAN = [
    "simple_tcp_packet",
    "simple_udp_packet",
    "simple_geneve_packet",
    "simple_nvgre_packet",
    "simple_vxlan_packet",
    "simple_gre_packet",
    "simple_gre_erspan_packet",
    "ipv4_erspan_pkt",
    "ipv4_erspan_platform_pkt",
    "simple_ipv4ip_packet",
    "simple_ip_packet",
    "simple_igmp_packet",
    "simple_rocev2_packet",
]


@pytest.mark.parametrize("builder", IPV4_BUILDERS_WITH_VLAN)
def test_vlan_tagged_packet_keeps_ip_options(builder):
    options = [IPOption_NOP()] * 4
    pkt = getattr(ptf.testutils, builder)(dl_vlan_enable=True, ip_options=options)

    ip = IP(bytes(pkt[IP]))
    assert ip.ihl == 6
    assert ip.options == options


@pytest.mark.parametrize(
    "builder, kwargs, field, value",
    [
        ("simple_tcp_packet", {"ip_frag": 5}, "frag", 5),
        ("simple_udp_packet", {"ip_flag": 2}, "flags", 2),
        ("simple_rocev2_packet", {"ip_flag": 2}, "flags", 2),
    ],
)
def test_vlan_tagged_packet_keeps_ip_flags_and_frag(builder, kwargs, field, value):
    pkt = getattr(ptf.testutils, builder)(dl_vlan_enable=True, **kwargs)

    assert IP(bytes(pkt[IP])).getfieldval(field) == value
