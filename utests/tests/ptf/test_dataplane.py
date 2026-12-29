# SPDX-FileCopyrightText: 2026 The P4 Language Consortium
# SPDX-License-Identifier: Apache-2.0

import logging
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Condition
from types import ModuleType
from uuid import uuid4

import pynng
import pytest

from ptf.dataplane import DataPlane, DataPlanePacketSourceNN, DataPlanePortPcap


def test_poll_success_unpacks_as_four_fields(scapy_simple_tcp_packet):
    expected = scapy_simple_tcp_packet
    raw = bytes(expected)
    result = DataPlane.PollSuccess(1, 3, raw, expected, 2.5)

    assert tuple(result) == (1, 3, raw, 2.5)
    assert result.expected_packet is expected
    assert "RECEIVED" in result.format()


def test_poll_failure_retains_recent_packets_and_full_count():
    dataplane = DataPlane.__new__(DataPlane)
    dataplane.cvar = Condition()
    dataplane.logger = logging.getLogger("dataplane")
    packets = [bytes([i]) for i in range(DataPlane.POLL_MAX_RECENT_PACKETS + 2)]
    dataplane.packet_queues = {(0, 1): [(pkt, 1.0) for pkt in packets]}

    result = dataplane.poll(port_number=1, timeout=0, exp_pkt=b"unmatched")

    assert isinstance(result, DataPlane.PollFailure)
    assert tuple(result) == (None, None, None, None)
    assert result.packet_count == len(packets)
    assert list(result.recent_packets) == packets[-DataPlane.POLL_MAX_RECENT_PACKETS :]
    assert f"{len(packets)} total packets" in result.format()


def test_poll_checks_new_packets_after_waiting(monkeypatch):
    dataplane = DataPlane.__new__(DataPlane)
    dataplane.cvar = Condition()
    dataplane.logger = logging.getLogger("dataplane")
    packets = [(b"unmatched", 1.0)]
    dataplane.packet_queues = {(0, 1): packets}

    def receive_packet(remaining):
        assert remaining > 0
        assert not packets
        packets.append((b"match", 2.0))

    monkeypatch.setattr(dataplane.cvar, "wait", receive_packet)
    result = dataplane.poll(port_number=1, timeout=2, exp_pkt=b"match")

    assert isinstance(result, DataPlane.PollSuccess)
    assert tuple(result) == (0, 1, b"match", 2.0)


def test_poll_checks_filters_in_order_and_skips_the_rest_on_rejection():
    dataplane = DataPlane.__new__(DataPlane)
    dataplane.cvar = Condition()
    dataplane.logger = logging.getLogger("dataplane")
    dataplane.packet_queues = {(0, 1): [(b"reject", 1.0), (b"accept", 2.0)]}
    calls = []

    def first_filter(packet):
        calls.append(("first", packet))
        return packet == b"accept"

    def second_filter(packet):
        calls.append(("second", packet))
        return True

    result = dataplane.poll(
        port_number=1, timeout=0, filters=[first_filter, second_filter]
    )

    assert tuple(result) == (0, 1, b"accept", 2.0)
    assert calls == [("first", b"reject"), ("first", b"accept"), ("second", b"accept")]


@pytest.fixture
def nn_pair():
    address = f"inproc://ptf-test-{uuid4()}"
    with pynng.Pair0(listen=address, recv_timeout=1000, send_timeout=1000) as peer:
        source = DataPlanePacketSourceNN(0, address, 1000, 1000)
        try:
            source.port_add(3)
            assert struct.unpack("<iii", peer.recv()) == (
                source.MSG_TYPE_PORT_ADD,
                3,
                0,
            )
            yield source, peer
        finally:
            source.close()


def test_nn_counters_handles_unsupported_and_successful_replies(nn_pair):
    source, peer = nn_pair
    header = struct.pack("<iii", source.MSG_TYPE_INFO_REP, 3, source.MSG_INFO_TYPE_CTRS)

    peer.send(header + struct.pack("<i", source.MSG_INFO_STATUS_NOT_SUPPORTED))
    assert source.recv() is None
    assert source.nn_counters[3] is None

    peer.send(header + struct.pack("<ii", source.MSG_INFO_STATUS_SUCCESS, 7))
    with pytest.raises(struct.error):
        source.recv()
    assert source.nn_counters[3] is None

    peer.send(header + struct.pack("<iii", source.MSG_INFO_STATUS_SUCCESS, 7, 9))
    assert source.recv() is None
    assert source.nn_counters[3] == (7, 9)


def test_nn_unsupported_counters_wake_the_waiting_request(nn_pair):
    source, peer = nn_pair
    with ThreadPoolExecutor(max_workers=1) as executor:
        request = executor.submit(source.get_nn_counters, 3, 5)
        assert struct.unpack("<iii", peer.recv()) == (
            source.MSG_TYPE_INFO_REQ,
            3,
            source.MSG_INFO_TYPE_CTRS,
        )
        peer.send(
            struct.pack(
                "<iiii",
                source.MSG_TYPE_INFO_REP,
                3,
                source.MSG_INFO_TYPE_CTRS,
                source.MSG_INFO_STATUS_NOT_SUPPORTED,
            )
        )
        assert source.recv() is None
        assert request.result(timeout=2) is None


def test_nn_closed_source_rejects_io(nn_pair):
    source, _ = nn_pair
    assert source.fileno() >= 0
    source.close()
    source.close()

    for operation, args in (
        (source.fileno, ()),
        (source.recv, ()),
        (source.port_bring_up, (3,)),
        (source.send, (3, b"packet")),
    ):
        with pytest.raises(RuntimeError, match="NNG packet source is closed"):
            operation(*args)


def test_pcap_port_uses_optional_backends_sendpacket(monkeypatch):
    class PcapHandle:
        def __init__(self):
            self.nonblocking = False

        def setnonblock(self):
            self.nonblocking = True

        def fileno(self):
            return 5

        def __next__(self):
            return 1.5, b"received"

        def sendpacket(self, packet):
            if not packet:
                raise OSError("send failed")
            return len(packet)

    handle = PcapHandle()
    pcap = ModuleType("pcap")
    monkeypatch.setattr(pcap, "pcap", lambda interface: handle, raising=False)
    monkeypatch.setitem(sys.modules, "pcap", pcap)

    port = DataPlanePortPcap("eth0", 2, 3)

    assert handle.nonblocking
    assert port.fileno() == 5
    assert port.recv() == (2, 3, b"received", 1.5)
    assert port.send(b"out") == 3
    with pytest.raises(OSError, match="send failed"):
        port.send(b"")


def test_pcap_port_reports_missing_optional_dependency(monkeypatch):
    monkeypatch.setitem(sys.modules, "pcap", None)

    with pytest.raises(ImportError, match="requires pypcap"):
        DataPlanePortPcap("eth0", 2, 3)
