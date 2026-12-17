# -*- coding: utf-8 -*-
"""The octets after the last object of an ICMP extension structure. C.f. #3769.

RFC 4884 section 7 lays out a structure as its header and its objects, so one to
three octets after the last object, too few for an object header, run short: unset
they are refused, each count with its ``[TypeNo N]`` tag. Wireshark's
``dissect_icmp_extension`` reads an object only while its header fits and flags none
of the octets left, so under ``PCAPKIT_MIMIC=wireshark`` they read silently as the
structure's ``excess`` and build back; four begin another object, whose length it
flags, so they stay refused. dpkt reads no structure, and Scapy reads them into the
first object's payload, a misreading, so both are as unset. ICMPv4 and ICMPv6 read
their structures through the same reader. An ICMPv4 Extended Echo Reply keeps the
octets after its second word, which Wireshark reads as a structure, as RFC 8335
section 3 lays out none there.

"""
from __future__ import annotations

import io
import itertools
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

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


def structure(*objects: bytes) -> bytes:
    """A version 2 structure holding ``objects``, with no checksum."""
    return bytes([0x20, 0, 0, 0]) + b''.join(objects)


def error4(kind: int) -> 'Callable[[bytes], bytes]':
    """An ICMPv4 error of ``kind`` whose length attribute counts :data:`FIELD4`, then a structure."""
    return lambda extension: bytes([kind, 0, 0, 0, 0, 32, 0, 0]) + FIELD4 + extension


def error6(kind: int) -> 'Callable[[bytes], bytes]':
    """An ICMPv6 error of ``kind`` whose length attribute counts :data:`FIELD6`, then a structure."""
    return lambda extension: bytes([kind, 0, 0, 0, 16, 0, 0, 0]) + FIELD6 + extension


def probe(kind: int) -> 'Callable[[bytes], bytes]':
    """An Extended Echo Request of ``kind``, its L bit set, then a structure."""
    return lambda extension: bytes([kind, 0, 0, 0, 0x12, 0x34, 1, 1]) + extension


#: ``(site, alias, build, objects)``: each message the reader runs after, and the objects
#: its structure holds before the octets under test.
SITES = (
    ('ICMPv4 Destination Unreachable', 'ICMPv4', error4(3), (MPLS,)),
    ('ICMPv4 Time Exceeded', 'ICMPv4', error4(11), (MPLS,)),
    ('ICMPv4 Time Exceeded, no object', 'ICMPv4', error4(11), ()),
    ('ICMPv4 Parameter Problem', 'ICMPv4', error4(12), (MPLS,)),
    ('ICMPv4 Extended Echo Request', 'ICMPv4', probe(42), (BY_NAME,)),
    ('ICMPv6 Destination Unreachable', 'ICMPv6', error6(1), (MPLS,)),
    ('ICMPv6 Time Exceeded', 'ICMPv6', error6(3), (MPLS,)),
    ('ICMPv6 Time Exceeded, no object', 'ICMPv6', error6(3), ()),
    ('ICMPv6 Extended Echo Request', 'ICMPv6', probe(160), (BY_NAME,)),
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


def trailing(alias: str, packet: bytes, count: int) -> str:
    """What refuses ``count`` octets after the last object."""
    return (f'{alias}: [TypeNo {packet[0]}] invalid format: {count} trailing octet(s), short of an extension '
            'object header')


class TrailingOctetsTests(unittest.TestCase):
    """One to three octets after the last object read only under Wireshark; four begin an object."""

    def test_one_to_three_octets_read_only_under_wireshark(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for (site, alias, build, objects), count, fill in itertools.product(SITES, (1, 2, 3), (0x00, 0xFF)):
            excess = bytes([fill]) * count
            packet = build(structure(*objects) + excess)
            for value in VALUES:
                with self.subTest(site=site, excess=excess.hex(), mimic=value), mimic(value):
                    if value != 'wireshark':
                        # The one-octet case carries its tag too.
                        with collect_protocol_warnings(), self.assertRaisesRegex(
                                ProtocolError, f'^{re.escape(trailing(alias, packet, count))}$'):
                            parse(alias, packet)
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = parse(alias, packet)
                    extension = layer.info.extension
                    self.assertEqual((len(extension.objects), extension.excess, messages),
                                     (len(objects), excess, []))
                    with collect_protocol_warnings() as messages:
                        rebuilt, made = protocol(alias).from_data(layer.info), construct(alias, layer)
                    self.assertEqual((rebuilt.data.hex(), made.data.hex(), messages),
                                     (packet.hex(), packet.hex(), []))

    def test_four_octets_after_the_last_object_are_refused_under_every_value(self) -> None:
        # Wireshark flags the object they begin: a length short of its header, or one past the structure.
        from pcapkit.utilities.exceptions import ProtocolError

        for (site, alias, build, objects), (excess, size) in itertools.product(
                SITES, ((bytes(4), 0), (b'\xff' * 4, 0xFFFF))):
            packet = build(structure(*objects) + excess)
            message = (f'{alias}: [TypeNo {packet[0]}] invalid format: extension object length {size}, short of '
                       'its header or past the 4 octet(s) left')
            for value in VALUES:
                with self.subTest(site=site, excess=excess.hex(), mimic=value), mimic(value), \
                        collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    parse(alias, packet)

    def test_an_excess_is_built_only_under_wireshark(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        objects = [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]
        for alias, kind, data in (('ICMPv4', 11, FIELD4[:28]), ('ICMPv6', 3, FIELD6[:48])):
            def build(excess: 'Any', alias: str = alias, kind: int = kind, data: bytes = data) -> bytes:
                return protocol(alias).from_fields(type=kind, code=0, body={
                    'data': data, 'extension': {'objects': objects, 'excess': excess}}).data

            for value, excess in itertools.product(VALUES, (b'\xab', bytearray(b'\xab\xcd\xef'))):
                with self.subTest(alias=alias, excess=bytes(excess).hex(), mimic=value), mimic(value):
                    if value != 'wireshark':
                        with collect_protocol_warnings(), self.assertRaisesRegex(
                                ProtocolError, f'^{re.escape(trailing(alias, bytes([kind]), len(excess)))}$'):
                            build(excess)
                        continue
                    with collect_protocol_warnings() as messages:
                        packet = build(excess)
                        layer = parse(alias, packet)
                    self.assertEqual((packet[-len(excess):], layer.info.extension.excess, messages),
                                     (bytes(excess), bytes(excess), []))
            for value, excess in itertools.product(VALUES, (bytes(4), 'abc', 1)):
                message = f'{alias}: [TypeNo {kind}] invalid extension excess: {excess!r}, not 3 octets or fewer'
                with self.subTest(alias=alias, excess=excess, mimic=value), mimic(value), \
                        collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    build(excess)

    def test_the_structure_checksum_covers_the_excess(self) -> None:
        from unittest import mock

        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        objects = [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]
        for excess in (b'\xab', b'\xab\xcd', b'\xab\xcd\xef'):
            with self.subTest(excess=excess.hex()):
                with mimic('wireshark'), mock.patch.object(config, 'CHECKSUM_VERIFY', True), \
                        collect_protocol_warnings() as messages:
                    packet = protocol('ICMPv4').from_fields(type=11, code=0, body={
                        'data': FIELD4[:28], 'extension': {'objects': objects, 'excess': excess}}).data
                    status = parse('ICMPv4', packet).info.extension.checksum_status
                # RFC 4884 section 7: the one's complement sum over the structure, the excess
                # zero-padded to a word, is all ones.
                octets = packet[8 + 128:] + bytes(len(excess) % 2)
                total = sum(int.from_bytes(octets[i:i + 2], 'big') for i in range(0, len(octets), 2))
                while total >> 16:
                    total = (total & 0xFFFF) + (total >> 16)
                self.assertEqual((status, total, messages), (ChecksumStatus.VALID, 0xFFFF, []))

    def test_an_extended_echo_reply_keeps_what_follows_its_second_word(self) -> None:
        # RFC 8335 section 3 lays out nothing there, which Wireshark reads as a structure.
        packet = bytes([43, 0, 0, 0, 0x12, 0x34, 1, 0b001_00_101]) + structure(BY_NAME)
        for value in VALUES:
            with self.subTest(mimic=value):
                with mimic(value), collect_protocol_warnings() as messages:
                    layer = parse('ICMPv4', packet)
                    rebuilt, made = protocol('ICMPv4').from_data(layer.info), construct('ICMPv4', layer)
                self.assertEqual((layer.info.data, 'extension' in layer.info, rebuilt.data.hex(), made.data.hex(),
                                  messages), (structure(BY_NAME), False, packet.hex(), packet.hex(), []))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_reads_them_into_the_first_object(self) -> None:
        from scapy.layers.inet import ICMP
        from scapy.layers.inet6 import ICMPv6DestUnreach

        from pcapkit.utilities.exceptions import ProtocolError

        for (alias, build, dissect), count in itertools.product(
                (('ICMPv4', error4(3), ICMP), ('ICMPv6', error6(1), ICMPv6DestUnreach)), (1, 2, 3)):
            excess = b'\xab' * count
            packet = build(structure(MPLS) + excess)
            with self.subTest(alias=alias, count=count):
                item = dissect(packet).ext.payload
                self.assertEqual((type(item).__name__, item.len, bytes(item.payload)),
                                 ('ICMPExtension_Object', 8, MPLS[4:] + excess))
                with mimic('scapy'), collect_protocol_warnings(), self.assertRaisesRegex(
                        ProtocolError, f'^{re.escape(trailing(alias, packet, count))}$'):
                    parse(alias, packet)


if __name__ == '__main__':
    unittest.main()
