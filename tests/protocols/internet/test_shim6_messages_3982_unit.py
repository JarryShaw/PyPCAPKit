# -*- coding: utf-8 -*-
"""A Shim6 header reads RFC 5533's fixed fields and option headers, with its checksum verified.

GitHub issue #3982. pcapkit read the body of a Shim6 header as octets; the
``Shim6`` class reads the P bit and the context tag and, for a control message, the
type, the Type-specific and S bits, the checksum, the fixed part and each option's
Type, C bit and Length (RFC 5533 section 5), keeping option contents and the rest
of a Keepalive, Probe or Error message as octets. Unset, a wrong checksum warns on
a parse under ``PCAPKIT_CHECKSUM_VERIFY``, and one given to a construction is
written as given; tshark 5.0.1 flags it (``shim6.checksum_bad.expert``), which is
as unset. A payload extension header whose Hdr Ext Len is not 0 warns, unless under
``wireshark``, which reads it silently; DPKT and Scapy read no Shim6 header at all.

"""
from __future__ import annotations

import io
import struct
import unittest
from unittest import mock

from tests._support import HAS_DPKT, HAS_SCAPY, VALUES, collect_warnings, mimic, skip_unless_pinned

#: Test tier (#1958): frames under each value of one process variable,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'


def checksum(data: bytes) -> int:
    """The one's complement of the one's complement sum of ``data``'s 16-bit words."""
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def summed(header: bytes) -> bytes:
    """``header`` with its Checksum filled in."""
    return header[:4] + struct.pack('!H', checksum(header[:4] + bytes(2) + header[6:])) + header[6:]


#: An I1 (RFC 5533 section 5.4): no next header, one unit, type 1, the Initiator
#: Context Tag and the Initiator Nonce.
I1 = summed(bytes((59, 1, 1, 0)) + bytes(2) + bytes.fromhex('00a1b2c3d4e5' '01020304'))
#: The I1 with a Locator List option of three octets, critical, padded to 8.
OPTION = (2 << 1 | 1).to_bytes(2, 'big') + (3).to_bytes(2, 'big') + b'abc' + bytes(1)
I1_OPTION = summed(bytes((59, 2, 1, 0)) + bytes(2) + bytes.fromhex('00a1b2c3d4e5' '01020304') + OPTION)
#: The I1 with a wrong checksum.
BAD = I1[:4] + b'\x12\x34' + I1[6:]
#: A payload extension header (RFC 5533 section 5.2) over UDP, Receiver Context Tag 1.
PAYLOAD = bytes.fromhex('1100' '800000000001')
#: The same with a Hdr Ext Len of 1, which RFC 5533 has 0.
PAYLOAD_LONG = bytes.fromhex('1101' '800000000001') + bytes(8)
#: An R1 whose Hdr Ext Len of 0 leaves no room for its fixed part.
SHORT = summed(bytes((59, 0, 2, 0)) + bytes(4))
#: UDP from 1234 to 9, Length 10, Checksum 0, carrying ``ok``.
UDP = bytes.fromhex('04d20009' '000a0000') + b'ok'


def ip6(payload: bytes) -> bytes:
    """An IPv6 header from ::1 to ::2 carrying ``payload`` at next header 140."""
    return (bytes.fromhex('60000000') + len(payload).to_bytes(2, 'big') + bytes((140, 64))
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def parse(octets: bytes):  # type: ignore[no-untyped-def]
    """The IPv6 layer ``octets`` parse as."""
    from pcapkit.protocols.internet.ipv6.protocol import IPv6

    return IPv6(io.BytesIO(octets), len(octets))


def header(ipv6):  # type: ignore[no-untyped-def]
    """The Shim6 header of ``ipv6``."""
    from pcapkit.const.ipv6.extension_header import ExtensionHeader

    return ipv6.extension_headers[ExtensionHeader.Shim6]


class ReadTests(unittest.TestCase):
    """Each format reads its fields, and rebuilds byte-exactly."""

    def test_an_i1_reads_its_type_tag_and_checksum(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        with collect_warnings() as messages:
            ipv6 = parse(ip6(I1))
        self.assertEqual(messages, [])
        self.assertEqual(str(ipv6.protochain), 'IPv6:Shim6')
        shim6 = header(ipv6)
        self.assertIs(type(shim6), Shim6)
        info = shim6.info
        self.assertEqual((info.p, info.type, info.specific, info.s, info.r), (False, 1, 0, False, False))
        self.assertEqual((info.context_tag, info.checksum, info.fields), (0xa1b2c3d4e5, I1[4:6], b'\x01\x02\x03\x04'))
        self.assertEqual((info.len, info.length, info.options), (1, 16, ()))

    def test_the_type_specific_bits_and_the_s_bit_read_and_build(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        for specific, s in ((5, False), (0x7F, True)):
            frame = summed(bytes((59, 1, 1, specific << 1 | s)) + bytes(2) + I1[6:])
            with self.subTest(specific=specific, s=s):
                info = header(parse(ip6(frame))).info
                self.assertEqual((info.type, info.specific, info.s), (1, specific, s))
                built = Shim6.from_fields(type=1, specific=specific, s=s, context_tag=0xa1b2c3d4e5,
                                          fields=b'\x01\x02\x03\x04')
                self.assertEqual(built.data, frame)

    def test_options_read_type_critical_length_and_padding(self) -> None:
        info = header(parse(ip6(I1_OPTION))).info
        self.assertEqual(len(info.options), 1)
        option = info.options[0]
        self.assertEqual((option.type, option.critical, option.length, option.data, option.padding),
                         (2, True, 3, b'abc', b'\x00'))

    def test_a_payload_header_reads_its_context_tag_and_next_layer(self) -> None:
        ipv6 = parse(ip6(PAYLOAD + UDP))
        self.assertEqual(str(ipv6.protochain), 'IPv6:Shim6:UDP:Raw')
        info = header(ipv6).info
        self.assertEqual((info.p, info.context_tag, info.type, info.checksum), (True, 1, None, None))

    def test_every_frame_rebuilds_byte_exactly_under_every_value(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for octets in (I1, I1_OPTION, BAD, PAYLOAD + UDP, PAYLOAD_LONG + UDP):
            for value in VALUES:
                with self.subTest(octets=octets.hex(), value=value), mimic(value):
                    frame = ip6(octets)
                    self.assertEqual(IPv6.from_data(parse(frame).info).data, frame)

    def test_a_fixed_part_past_the_header_is_refused_under_every_value(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                ipv6 = parse(ip6(SHORT))
                self.assertEqual(list(ipv6.extension_headers), [])
                self.assertIs(type(ipv6.payload), Raw)
                self.assertIn('fixed part needs', str(ipv6.payload.info.error))

    def test_a_cut_at_every_octet_reads_and_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        for size in range(2, len(I1_OPTION) + 1):
            with self.subTest(size=size), collect_warnings():
                octets = I1_OPTION[:size]
                shim6 = Shim6(io.BytesIO(octets), size)
                self.assertEqual(Shim6.from_data(shim6.info).data, octets)
                self.assertEqual(shim6.info.data, octets[2:])


class ChecksumTests(unittest.TestCase):
    """A wrong checksum warns on a parse, and is written as given to a construction."""

    def test_a_wrong_checksum_warns_under_checksum_verify(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        for value in VALUES:
            with self.subTest(value=value), mimic(value), mock.patch.object(config, 'CHECKSUM_VERIFY', True), \
                    collect_warnings() as messages:
                info = header(parse(ip6(BAD))).info
            self.assertIs(info.checksum_status, ChecksumStatus.INVALID)
            self.assertEqual(messages, [f'Shim6: checksum 0x1234 is wrong; {int.from_bytes(I1[4:6], "big"):#06x} expected'])

    def test_a_right_checksum_is_valid(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        with mock.patch.object(config, 'CHECKSUM_VERIFY', True), collect_warnings() as messages:
            info = header(parse(ip6(I1_OPTION))).info
        self.assertEqual(messages, [])
        self.assertIs(info.checksum_status, ChecksumStatus.VALID)

    def test_a_construction_computes_the_checksum(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        built = Shim6.from_fields(type=1, context_tag=0xa1b2c3d4e5, fields=b'\x01\x02\x03\x04',
                                  options=[(2, True, b'abc')])
        self.assertEqual(built.data, I1_OPTION)

    def test_a_wrong_checksum_given_to_a_construction_is_written_under_every_value(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        for value in VALUES:
            with self.subTest(value=value), mimic(value), collect_warnings() as messages:
                built = Shim6.from_fields(type=1, context_tag=0xa1b2c3d4e5, fields=b'\x01\x02\x03\x04',
                                          checksum=b'\x12\x34')
            self.assertEqual(built.data, BAD)
            self.assertEqual(messages, [])

    def test_a_rebuild_keeps_a_wrong_checksum_silently(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        with collect_warnings() as messages:
            shim6 = Shim6(io.BytesIO(BAD), len(BAD))
            self.assertEqual(Shim6.from_data(shim6.info).data, BAD)
        self.assertEqual(messages, [])


class PayloadLengthTests(unittest.TestCase):
    """A payload extension header's Hdr Ext Len other than 0, under each value."""

    def test_a_parse_warns_unless_under_wireshark(self) -> None:
        for value in VALUES:
            with self.subTest(value=value), mimic(value), collect_warnings() as messages:
                info = header(parse(ip6(PAYLOAD_LONG + UDP))).info
            self.assertEqual((info.len, info.length, info.context_tag), (1, 16, 1))
            expected = [] if value == 'wireshark' else [
                'Shim6: Hdr Ext Len 1 of a payload extension header, where RFC 5533 has 0']
            self.assertEqual(messages, expected)

    def test_a_construction_is_refused_unless_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.shim6.protocol import Shim6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                if value == 'wireshark':
                    built = Shim6.from_fields(next=17, p=True, context_tag=1, fields=bytes(8))
                    self.assertEqual(built.data, PAYLOAD_LONG)
                    continue
                with self.assertRaisesRegex(ProtocolError, r'^Shim6: Hdr Ext Len 1 of a payload'):
                    Shim6.from_fields(next=17, p=True, context_tag=1, fields=bytes(8))


class IPv4Tests(unittest.TestCase):
    """Over IPv4, the header is read under ``wireshark`` alone."""

    def test_wireshark_reads_it_and_the_rest_refuse(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.shim6.protocol import Shim6
        from pcapkit.protocols.misc.raw.protocol import Raw

        frame = IPv4.from_fields(src='192.0.2.1', dst='198.51.100.2', protocol=140, payload=I1).data
        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                ipv4 = IPv4(io.BytesIO(frame), len(frame))
                self.assertIs(type(ipv4.payload), Shim6 if value == 'wireshark' else Raw)


class EngineTests(unittest.TestCase):
    """DPKT and Scapy, where installed, read no Shim6 header, as their rows say."""

    @unittest.skipUnless(HAS_DPKT, 'dpkt is not installed')
    def test_dpkt_keeps_the_header_as_octets(self) -> None:
        import dpkt  # pylint: disable=import-error

        self.assertEqual(dpkt.ip6.IP6(ip6(BAD)).data, BAD)

    @unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
    def test_scapy_reads_the_header_as_raw(self) -> None:
        import scapy  # pylint: disable=import-error
        from scapy.layers.inet6 import IPv6  # pylint: disable=import-error
        from scapy.packet import Raw  # pylint: disable=import-error

        skip_unless_pinned(self, 'scapy', scapy.__version__)
        payload = IPv6(ip6(BAD)).payload
        self.assertIs(type(payload), Raw)
        self.assertEqual(bytes(payload), BAD)


if __name__ == '__main__':
    unittest.main()
