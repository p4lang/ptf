# Copyright 2015 Antonin Bas
# SPDX-License-Identifier: Apache-2.0

import warnings

from io import StringIO
import sys
from . import packet


class MaskException(Exception):
    """Generic Mask Exception"""

    pass


class Mask:
    def __init__(self, exp_pkt, ignore_extra_bytes=False, dont_care_all=False):
        self.exp_pkt = exp_pkt
        self.size = len(exp_pkt)
        self.valid = True
        self.mask = [0] * self.size if dont_care_all else [0xFF] * self.size
        self.ignore_extra_bytes = ignore_extra_bytes

    def set_care(self, offset, bitwidth):
        for idx in range(offset, offset + bitwidth):
            offsetB = idx // 8
            offsetb = idx % 8
            self.mask[offsetB] = self.mask[offsetB] | (1 << (7 - offsetb))

    def set_care_all(self):
        self.mask = [0xFF] * self.size

    def set_care_packet(self, hdr_type, field_name):
        offset, bitwidth = self._calculate_fields_offset_and_bitwidth(
            hdr_type, field_name
        )
        self.set_care(offset, bitwidth)

    def set_do_not_care(self, offset, bitwidth):
        # a very naive but simple method
        # we do it bit by bit :)
        for idx in range(offset, offset + bitwidth):
            offsetB = idx // 8
            offsetb = idx % 8
            self.mask[offsetB] = self.mask[offsetB] & (~(1 << (7 - offsetb)))

    def set_do_not_care_all(self):
        self.mask = [0] * self.size

    def set_do_not_care_packet(self, hdr_type, field_name):
        offset, bitwidth = self._calculate_fields_offset_and_bitwidth(
            hdr_type, field_name
        )
        self.set_do_not_care(offset, bitwidth)

    def set_do_not_care_scapy(self, hdr_type, field_name):
        warnings.warn(
            '"set_do_not_care_scapy" is going to be deprecated, please '
            'switch to the new one: "set_do_not_care_packet"',
            DeprecationWarning,
        )
        self.set_do_not_care_packet(hdr_type, field_name)

    def set_ignore_extra_bytes(self):
        self.ignore_extra_bytes = True

    def is_valid(self):
        return self.valid

    def pkt_match(self, pkt):
        # just to be on the safe side
        pkt = bytearray(bytes(pkt))
        # we fail if we don't match on sizes, or if ignore_extra_bytes is set,
        # fail if we have not received at least size bytes
        if (not self.ignore_extra_bytes and len(pkt) != self.size) or len(
            pkt
        ) < self.size:
            return False
        exp_pkt = bytearray(bytes(self.exp_pkt))
        for i in range(self.size):
            if (exp_pkt[i] & self.mask[i]) != (pkt[i] & self.mask[i]):
                return False
        return True

    def _calculate_fields_offset_and_bitwidth(self, hdr_type, field_name):
        if hdr_type not in self.exp_pkt:
            self.valid = False
            raise MaskException("Unknown header type")

        try:
            fields = self._header_fields(hdr_type)
        except Exception as ex:  # noqa
            self.valid = False
            raise MaskException("Can not build or decode Packet") from ex

        if field_name not in [name for name, _ in fields]:
            self.valid = False
            raise MaskException("Field %s does not exist in frame" % field_name)

        hdr_offset = self.size - len(self.exp_pkt[hdr_type])
        offset = 0
        bitwidth = 0
        for name, bits in fields:
            if name == field_name:
                bitwidth = bits
                break
            offset += bits
        return hdr_offset * 8 + offset, bitwidth

    def _header_fields(self, hdr_type):
        """Return (name, width in bits) of each field present in the header,
        in the order in which they are sent."""
        header = self.exp_pkt[hdr_type]
        if hasattr(header, "args_details"):  # bf_pktpy
            return header.args_details()

        from scapy.fields import FCSField

        # build & parse packet to be sure all fields are correctly filled
        parsed = header.__class__(bytes(header))
        present = parsed.fields
        fields = []
        for field in hdr_type.fields_desc:
            if field.name not in present:
                continue
            try:
                bits = field.size
            except Exception:  # noqa
                if isinstance(field, FCSField):
                    # addfield writes nothing: it goes at the end of the packet
                    bits = 8 * field.sz
                else:
                    # "sz" is not always the width on the wire, for example for
                    # the ARP addresses, whose type depends on the packet
                    value = parsed.getfieldval(field.name)
                    bits = 8 * len(field.addfield(parsed, b"", value))
            fields.append((field.name, bits))
        return fields

    def __str__(self):
        old_stdout = sys.stdout
        sys.stdout = buffer = StringIO()
        print("\npacket status: %s" % "OK" if self.valid else "INVALID")
        print("packet:")
        packet.hexdump(self.exp_pkt)  # noqa
        print("\npacket's mask:")
        packet.hexdump(self.mask)  # noqa

        sys.stdout = old_stdout
        return buffer.getvalue()
