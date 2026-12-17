# -*- coding: utf-8 -*-
"""The ICMP extension reader under ``PCAPKIT_MIMIC=wireshark``. C.f. #3809.

``dissect_icmp_extension`` returns silently on fewer octets than its four-octet
header, and before reading any object past a version other than 1 and 2, so under
``wireshark`` the first stay in the original datagram field, or are an Extended Echo
Request's ``data``, and the second are the structure's ``data``; each builds back.
Unset, and under ``dpkt`` and ``scapy``, both read as before. It sums the checksum only
up to the end of the first Interface Identification Object, short of the whole
structure RFC 4884 section 7 has it cover, which :mod:`pcapkit` does not follow.

"""
from __future__ import annotations

import io
import itertools
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, collect_protocol_warnings, collect_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An IPv4 header (protocol UDP) and the first eight octets of its payload, zero-padded
#: to the 128 octets an extension follows (RFC 4884 section 4.1).
FIELD4 = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000') + bytes(100)

#: The same for an IPv6 header (next header UDP), from ``2001:db8::1`` to ``2001:db8::2``.
FIELD6 = (bytes.fromhex('6000000000081140' '20010db8000000000000000000000001' '20010db8000000000000000000000002'
                        '3039003500080000') + bytes(80))

#: An MPLS Label Stack Object of one entry: label 16, S set, TTL 1 (RFC 4950 section 5).
MPLS = bytes.fromhex('00080101' '00010101')

#: An Interface Identification Object naming ``eth0`` (RFC 8335 section 2.1).
BY_NAME = bytes.fromhex('00080301') + b'eth0'


def structure(*objects: bytes, version: int = 2) -> bytes:
    """A structure of ``version`` holding ``objects``, with no checksum."""
    return bytes([version << 4, 0, 0, 0]) + b''.join(objects)


def error(kind: int, unit: int) -> 'Callable[[bytes], bytes]':
    """An error of ``kind`` whose length attribute counts its field in words of ``unit`` octets, then ``tail``."""
    field, words = (FIELD4, 32) if unit == 4 else (FIELD6, 16)
    attribute = bytes([0, words, 0, 0]) if unit == 4 else bytes([words, 0, 0, 0])
    return lambda tail: bytes([kind, 0, 0, 0]) + attribute + field + tail


def probe(kind: int) -> 'Callable[[bytes], bytes]':
    """An Extended Echo Request of ``kind``, its L bit set, then ``tail``."""
    return lambda tail: bytes([kind, 0, 0, 0, 0x12, 0x34, 1, 1]) + tail


#: ``(site, alias, build, field, objects)``: each message the reader runs after, the
#: field before its structure, and the objects one holds.
SITES = (
    ('ICMPv4 Destination Unreachable', 'ICMPv4', error(3, 4), FIELD4, (MPLS,)),
    ('ICMPv4 Time Exceeded', 'ICMPv4', error(11, 4), FIELD4, (MPLS,)),
    ('ICMPv4 Parameter Problem', 'ICMPv4', error(12, 4), FIELD4, (MPLS,)),
    ('ICMPv4 Extended Echo Request', 'ICMPv4', probe(42), b'', (BY_NAME,)),
    ('ICMPv6 Destination Unreachable', 'ICMPv6', error(1, 8), FIELD6, (MPLS,)),
    ('ICMPv6 Time Exceeded', 'ICMPv6', error(3, 8), FIELD6, (MPLS,)),
    ('ICMPv6 Extended Echo Request', 'ICMPv6', probe(160), b'', (BY_NAME,)),
)


def protocol(alias: str) -> 'Any':
    """The class ``alias`` names."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return {'ICMPv4': ICMPv4, 'ICMPv6': ICMPv6}[alias]


def parse(alias: str, packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    return protocol(alias)(io.BytesIO(packet), len(packet))


def construct(alias: str, layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    return protocol(alias).from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                                       body=layer.info)


def roundtrip(test: unittest.TestCase, alias: str, packet: bytes) -> 'Any':
    """``packet`` parsed, rebuilt and made again, silently and as it was; its data model."""
    with collect_protocol_warnings() as messages:
        layer = parse(alias, packet)
        rebuilt, made = protocol(alias).from_data(layer.info), construct(alias, layer)
    test.assertEqual((rebuilt.data.hex(), made.data.hex(), messages), (packet.hex(), packet.hex(), []))
    return layer.info


def total(octets: bytes) -> int:
    """The one's complement sum of ``octets``, zero-padded to a whole number of words."""
    octets += bytes(len(octets) % 2)
    value = sum(int.from_bytes(octets[i:i + 2], 'big') for i in range(0, len(octets), 2))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return value


class WiresharkExtensionReaderTests(unittest.TestCase):
    """The three sites at which the reader follows, or departs from, ``dissect_icmp_extension``."""

    def test_fewer_octets_than_a_header_read_only_under_wireshark(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for (site, alias, build, field, _), count, fill in itertools.product(SITES, (1, 2, 3), (0x00, 0xFF)):
            tail = bytes([fill]) * count
            packet = build(tail)
            refused = (f'{alias}: [TypeNo {packet[0]}] invalid format: {count} octet(s) past the original datagram '
                       'hold no extension header')
            for value in VALUES:
                with self.subTest(site=site, tail=tail.hex(), mimic=value), mimic(value):
                    if value != 'wireshark':
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(refused)}$'):
                            parse(alias, packet)
                        continue
                    info = roundtrip(self, alias, packet)
                    # They stay in the field, or are the request's data, as no structure is read.
                    self.assertEqual((info.data, info.extension), (field + tail, None))

    def test_a_construction_builds_them_only_under_wireshark(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for (site, alias, build, field, _), value in itertools.product(SITES, VALUES):
            packet = build(b'\xab\xcd\xef')
            if field:
                words = len(field) // (4 if alias == 'ICMPv4' else 8)
                body = {'datagram_length': words, 'data': field + b'\xab\xcd\xef'}  # type: dict[str, Any]
                refused = f'invalid length attribute: {words} words, for an original datagram field of 131 octet(s)'
            else:
                body = {'id': 0x1234, 'seq': 1, 'local': True, 'data': b'\xab\xcd\xef'}
                refused = 'invalid format: 3 octet(s) past the original datagram hold no extension header'
            with self.subTest(site=site, mimic=value), mimic(value):
                if value != 'wireshark':
                    with collect_protocol_warnings(), self.assertRaisesRegex(
                            ProtocolError, f'^{re.escape(f"{alias}: [TypeNo {packet[0]}] {refused}")}$'):
                        protocol(alias).from_fields(type=packet[0], code=0, body=body)
                    continue
                with collect_protocol_warnings() as messages:
                    made = protocol(alias).from_fields(type=packet[0], code=0, checksum=b'\x00\x00', body=body)
                self.assertEqual((made.data.hex(), made.info.extension, messages), (packet.hex(), None, []))

    def test_wireshark_reads_no_object_past_a_version_other_than_1_and_2(self) -> None:
        for (site, alias, build, _, objects), version, tail in itertools.product(
                SITES, (0, 1, 2, 3, 15), (b'', b'\xab')):
            octets = b''.join(objects) + tail
            packet = build(structure(*objects, version=version) + tail)
            with self.subTest(site=site, version=version, tail=tail.hex()), mimic('wireshark'):
                extension = roundtrip(self, alias, packet).extension
                if version in (1, 2):
                    self.assertEqual((len(extension.objects), extension.get('excess', b''), 'data' in extension),
                                     (len(objects), tail, False))
                    continue
                # dissect_icmp_extension returns before reading any object, or an excess.
                self.assertEqual((extension.version, extension.objects, extension.data, 'excess' in extension),
                                 (version, (), octets, False))
        # A bare header holds no octets to keep.
        with mimic('wireshark'):
            extension = roundtrip(self, 'ICMPv4', error(11, 4)(structure(version=3))).extension
        self.assertEqual((extension.objects, 'data' in extension), ((), False))

    def test_the_other_values_read_the_objects_past_any_version(self) -> None:
        from pcapkit.protocols.internet.icmp.data import MPLSLabelStackObject

        packet = error(11, 4)(structure(MPLS, version=3))
        warned = 'ICMPv4: [TypeNo 11] invalid extension version: 3, not 2'
        for value, messages in ((None, [warned]), ('dpkt', [warned]), ('scapy', [])):
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as caught:
                extension = parse('ICMPv4', packet).info.extension
            self.assertEqual((tuple(type(item) for item in extension.objects), 'data' in extension, caught),
                             ((MPLSLabelStackObject,), False, messages))

    def test_the_structure_data_is_built_only_where_a_parse_keeps_it(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        objects = [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]

        def build(extension: 'dict[str, Any]') -> bytes:
            return protocol('ICMPv4').from_fields(type=11, code=0, checksum=b'\x00\x00', body={
                'data': FIELD4[:28], 'extension': dict(extension, checksum=b'\x00\x00')}).data

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                if value != 'wireshark':
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, re.escape(
                            'ICMPv4: [TypeNo 11] invalid extension data: read back as objects after version 3') + '$'):
                        build({'version': 3, 'data': MPLS})
                    continue
                with collect_protocol_warnings() as messages:
                    packet = build({'version': 3, 'data': bytearray(MPLS)})
                self.assertEqual((packet.hex(), messages), (error(11, 4)(structure(MPLS, version=3)).hex(), []))
        with mimic('wireshark'):
            for extension, message in (
                    ({'version': 2, 'data': MPLS}, 'invalid extension data: read back as objects after version 2'),
                    ({'version': 3, 'objects': objects}, 'invalid extension structure: objects or an excess after '
                                                         'version 3, read back as data under Wireshark'),
                    ({'version': 3, 'excess': b'\xab'}, 'invalid extension structure: objects or an excess after '
                                                        'version 3, read back as data under Wireshark'),
                    ({'version': 3, 'data': 'abc'}, "invalid extension data: 'abc', not octets"),
            ):
                with self.subTest(extension=extension), collect_protocol_warnings(), self.assertRaisesRegex(
                        ProtocolError, f'^{re.escape(f"ICMPv4: [TypeNo 11] {message}")}$'):
                    build(extension)

    def test_the_checksum_covers_the_whole_structure_under_every_value(self) -> None:
        # RFC 4884 section 7: dissect_icmp_extension sums only up to the end of the first Interface
        # Identification Object, so it would flag these; pcapkit does not follow it.
        from unittest import mock

        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        objects = [{'class_num': 3, 'name': 'eth0'}, {'class_num': 200, 'data': b'abcd'}]  # then a class not decoded
        cases = [(alias, kind, value, {'objects': objects}) for (alias, kind), value in itertools.product(
            (('ICMPv4', 42), ('ICMPv6', 160)), VALUES)]
        # Past a version other than 1 and 2 it verifies none, which is as unset.
        cases.append(('ICMPv4', 42, 'wireshark', {'version': 3, 'data': BY_NAME + bytes.fromhex('0008c800') + b'abcd'}))
        for alias, kind, value, extension in cases:
            with self.subTest(alias=alias, mimic=value, version=extension.get('version', 2)), mimic(value), \
                    mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                with collect_warnings() as messages:
                    packet = protocol(alias).from_fields(type=kind, code=0, body={
                        'id': 0x1234, 'seq': 1, 'local': True, 'extension': extension}).data
                    status = parse(alias, packet).info.extension.checksum_status
                octets = packet[8:]
                self.assertEqual((status, total(octets), messages), (ChecksumStatus.VALID, 0xFFFF, []))
                # The span Wireshark sums, up to the end of the Interface Identification Object, does not.
                self.assertNotEqual(total(octets[:4 + len(BY_NAME)]), 0xFFFF)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_places_a_structure_by_size_and_verifies_no_checksum(self) -> None:
        from scapy.layers.inet import ICMP

        # A 139-octet message, under the 144 octets past which Scapy reads a structure.
        self.assertIsNone(ICMP(error(11, 4)(b'\xab\xcd\xef')).ext)
        # Past them it reads one at octet 136, whatever the attribute: here inside the field it counts.
        longer = bytes([11, 0, 0, 0, 0, 40, 0, 0]) + FIELD4 + bytes(32) + b'\xab\xcd\xef'
        self.assertIsNotNone(ICMP(longer).ext)
        # A wrong checksum: Scapy compares the sum, an integer, with two octets.
        wrong = error(11, 4)(bytes([0x20, 0, 0x12, 0x34]) + MPLS)
        self.assertEqual(ICMP(wrong).ext.chksum, 0x1234)


if __name__ == '__main__':
    unittest.main()
