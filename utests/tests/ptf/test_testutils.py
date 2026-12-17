# Copyright 2021 Nex Sabre
# SPDX-License-Identifier: Apache-2.0

from scapy.layers.inet import IP, IPOption_NOP

from ptf.testutils import (
    add_filter,
    get_filters,
    reset_filters,
    simple_geneve_packet,
    simple_igmp_packet,
    simple_nvgre_packet,
    simple_qinq_tcp_packet,
    simple_tcp_packet,
    simple_tcpv6_packet,
    simple_udp_packet,
)


def test_simple_igmp_packet__proper_setting_mrtime_mrcode():
    simple_packet = simple_igmp_packet(igmp_mrtime=10)
    assert simple_packet["IGMP"].mrcode == 10


def test_simple_tcp_packets_use_same_default_payload():
    tcp_payload = bytes(simple_tcp_packet()["TCP"].payload)
    tcpv6_payload = bytes(simple_tcpv6_packet()["TCP"].payload)

    assert tcp_payload[: len(tcpv6_payload)] == tcpv6_payload


def test_payload_is_padded_to_packet_length():
    pkt = simple_tcp_packet(pktlen=60, payload=b"abc")

    assert len(pkt) == 60
    assert bytes(pkt["TCP"].payload) == b"abc" + bytes(range(3))


def test_payload_is_truncated_to_packet_length():
    pkt = simple_tcp_packet(pktlen=60, payload=b"a" * 100)

    assert len(pkt) == 60
    assert bytes(pkt["TCP"].payload) == b"a" * 6


def test_protocol_specific_and_generic_payload_are_mutually_exclusive():
    try:
        simple_udp_packet(payload=b"generic", udp_payload=b"legacy")
    except ValueError as error:
        assert str(error) == "Specify either payload or udp_payload, not both"
    else:
        raise AssertionError("Expected conflicting payload arguments to fail")


def test_reset_filters_removes_the_added_filters():
    add_filter(bool)
    reset_filters()
    add_filter(bool)
    assert get_filters() == [bool]
    reset_filters()
    assert get_filters() == []


def test_simple_geneve_packet_sets_version_and_reserved_fields():
    pkt = simple_geneve_packet(geneve_ver=1, geneve_reserved=0x2A, geneve_reserved2=5)
    assert pkt["GENEVE"].version == 1
    assert pkt["GENEVE"].reserved == 0x2A
    assert pkt["GENEVE"].reserved2 == 5


def test_simple_nvgre_packet_sets_version():
    pkt = simple_nvgre_packet(nvgre_version=1)
    assert pkt["NVGRE"].version == 1


def test_simple_qinq_tcp_packet_sets_ip_options():
    pkt = simple_qinq_tcp_packet(ip_options=[IPOption_NOP()])
    ip_hdr = IP(bytes(pkt[IP]))
    assert ip_hdr.ihl == 6
    assert isinstance(ip_hdr.options[0], IPOption_NOP)
