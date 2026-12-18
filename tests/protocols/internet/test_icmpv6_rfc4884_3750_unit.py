# -*- coding: utf-8 -*-
"""ICMPv6 reads the ICMP Extension Structure, and types 150, 160 and 161. C.f. #3750.

RFC 4884 sections 4.4 and 4.5 give Destination Unreachable and Time Exceeded a length
attribute counting their original datagram field in 64-bit words, and the structure
after it is read and made by the ICMP base, as for ICMPv4 (#2983). RFC 4065 section 8
lays out the Experimental Mobility message of type 150, whose CARD and CXTP bodies the
base reads, and RFC 8335 sections 2 and 3 the Extended Echo Request and Reply. A value
rule warns on a parse and a rebuild and is refused on a construction (#3234); under
``PCAPKIT_MIMIC`` it reads and builds silently where its engine does, as the Mimic Mode
table of the ICMP page has it.

"""
from __future__ import annotations

import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPv6 header (next header UDP, ::1 to ::2) and its UDP header, then that packet
#: zero-padded to the 128 octets an extension follows (RFC 4884 section 4.4).
QUOTED = (bytes.fromhex('6000000000081140') + bytes(15) + b'\x01' + bytes(15) + b'\x02'
          + bytes.fromhex('3039003500080000'))
FIELD = QUOTED + bytes(80)


def obj(class_num: int, c_type: int, payload: bytes) -> bytes:
    """An extension object: its length, Class-Num and C-Type, then ``payload`` (RFC 4884 section 8)."""
    return (4 + len(payload)).to_bytes(2, 'big') + bytes([class_num, c_type]) + payload


def structure(*objects: bytes, version: int = 2) -> bytes:
    """An extension structure: version, zero reserved bits and checksum, then ``objects`` (RFC 4884 section 7)."""
    return bytes([version << 4, 0]) + bytes(2) + b''.join(objects)


def error(extension: bytes, *, kind: int = 3, words: int = 16, field: bytes = FIELD) -> bytes:
    """An ICMPv6 error message of ``kind``, code 0 and a zero checksum, its length attribute ``words``."""
    return bytes([kind, 0, 0, 0, words, 0, 0, 0]) + field + extension


def probe(extension: bytes = b'', *, local: bool = True) -> bytes:
    """An Extended Echo Request: identifier 0x1234, sequence number 1 and the L bit (RFC 8335 section 2)."""
    return bytes([160, 0, 0, 0, 0x12, 0x34, 1, int(local)]) + extension


def mobility(subtype: int, body: bytes = b'') -> bytes:
    """An Experimental Mobility message of ``subtype``: its reserved octets, then ``body`` (RFC 4065 section 8)."""
    return bytes([150, 0, 0, 0, subtype, 0, 0, 0]) + body


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


#: An MPLS Label Stack Object of one entry: label 16, S set, TTL 1 (RFC 4950 section 5).
MPLS = obj(1, 1, bytes.fromhex('00010101'))
#: An Interface Identification Object by name (RFC 8335 section 2.1).
BY_NAME = obj(3, 1, b'eth0')


def by_address(afi: int, address: bytes) -> bytes:
    """An Interface Information Object of the incoming interface by an IP Address Sub-Object (RFC 5837 section 4.2)."""
    return obj(2, 0x04, afi.to_bytes(2, 'big') + bytes(2) + address)


V6 = ipaddress.ip_address('2001:db8::1')
TE, PROBE = 'ICMPv6: [TypeNo 3]', 'ICMPv6: [TypeNo 160]'


class ExtensionTests(unittest.TestCase):
    """The structure after a Destination Unreachable or Time Exceeded message's datagram."""

    def test_each_error_reads_and_rebuilds_its_extension(self) -> None:
        from pcapkit.protocols.internet.icmp.data import LabelStackEntry, MPLSLabelStackObject
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        stack = MPLSLabelStackObject(length=8, class_num=1, c_type=1,
                                     entries=(LabelStackEntry(label=16, exp=0, s=True, ttl=1),))
        for kind in (1, 3):
            packet = error(structure(MPLS), kind=kind)
            for value in VALUES:
                with self.subTest(type=kind, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                        rebuilt = ICMPv6.from_data(layer.info)
                    info = layer.info
                    self.assertEqual((info.datagram_length, info.unused, info.data, info.extension.objects, messages),
                                     (16, b'\x00\x00\x00', FIELD, (stack,), []))
                    self.assertEqual((rebuilt.data.hex(), construct(layer).data.hex()), (packet.hex(), packet.hex()))

    def test_a_construction_counts_the_field_in_64_bit_words(self) -> None:
        # RFC 4884 section 4.4: the field is zero-padded to a 64-bit boundary, and to 128 octets.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        mapping = {'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}
        extension = {'checksum': b'\x00\x00', 'objects': [mapping]}
        for case, data, words, field in (
                ('a field short of 128 octets', QUOTED, 16, FIELD),
                ('a field of 130 octets', QUOTED + bytes(82), 17, QUOTED + bytes(88)),
        ):
            with self.subTest(case=case):
                made = ICMPv6.from_fields(type=1, code=0, body={'data': data, 'extension': extension})
                self.assertEqual(made.data.hex(), error(structure(MPLS), kind=1, words=words, field=field).hex())
        # With no extension the attribute is zero and the field is not padded; the Unused set is
        # reserved bits, which Wireshark builds silently (#3808).
        with mimic('wireshark'):
            made = ICMPv6.from_fields(type=3, code=0, body={'data': QUOTED, 'unused': b'abc'})
        self.assertEqual(made.data.hex(), (bytes([3, 0, 0, 0, 0]) + b'abc' + QUOTED).hex())

    def test_a_zero_attribute_reads_no_extension(self) -> None:
        # RFC 4884 section 5.4: a zero length attribute says there is no extension.
        packet = error(b'', kind=1, words=0, field=FIELD + structure(MPLS))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                info = parse(packet).info
            self.assertEqual((info.datagram_length, info.data, info.extension, messages),
                             (0, FIELD + structure(MPLS), None, []))

    def test_an_attribute_past_the_field_is_a_rule_under_every_value(self) -> None:
        # Wireshark marks it malformed, and reads one of 128 words or more as a negative count.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for words in (30, 200):
            past = f'{TE} invalid length attribute: {words} words, past the 140 octet(s) of the original datagram field'
            built = f'{TE} invalid length attribute: {words} words, for an original datagram field of 140 octet(s)'
            packet = error(b'', words=words, field=FIELD + structure(MPLS))
            for value in VALUES:
                with self.subTest(words=words, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual((layer.info.data, layer.info.extension, messages),
                                     (FIELD + structure(MPLS), None, [past]))
                    with collect_protocol_warnings() as messages:
                        again = ICMPv6.from_data(layer.info)
                    self.assertEqual((again.data.hex(), messages), (packet.hex(), [built, past]))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                        construct(layer)

    def test_an_attribute_short_of_128_octets_places_no_structure(self) -> None:
        # RFC 4884 section 5.1: a structure begins 128 octets or more into the field, so the octets after an
        # attribute counting fewer stay in it. Wireshark and Scapy check no attribute, and read it silently.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, packet, words, field in (
                # A Port Unreachable whose attribute counts 8 of the 48 octets it quotes.
                ('48 octets', bytes([1, 4, 0, 0, 1, 0, 0, 0]) + QUOTED, 1, QUOTED),
                ('a structure after 56 octets', error(structure(MPLS), kind=1, words=7, field=QUOTED + bytes(8)), 7,
                 QUOTED + bytes(8) + structure(MPLS)),
        ):
            name = f'ICMPv6: [TypeNo 1] invalid length attribute: {words} words'
            short = f'{name}, short of the 128 octets of original datagram an extension follows'
            built = f'{name}, for an original datagram field of {len(field)} octet(s)'
            for value in VALUES:
                strict = value not in ('wireshark', 'scapy')
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    info = layer.info
                    self.assertEqual((info.datagram_length, info.data.hex(), info.extension, messages),
                                     (words, field.hex(), None, [short] if strict else []))
                    with collect_protocol_warnings() as messages:
                        again = ICMPv6.from_data(info)
                    self.assertEqual((again.data.hex(), messages), (packet.hex(), [built, short] if strict else []))
                    if strict:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(built)}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_a_construction_refuses_an_attribute_no_parse_reads_back(self) -> None:
        # RFC 4884 sections 3 and 5.4.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        extension = {'objects': [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]}
        for words, message in (
                (7, '7 words before an extension, short of the 128 octets of original datagram it follows'),
                (0, '0 words before an extension, which a zero says there is none of'),
        ):
            with self.subTest(words=words), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"{TE} invalid length attribute: {message}")}$'):
                ICMPv6.from_fields(type=3, code=0, body={'data': QUOTED + bytes(8), 'datagram_length': words,
                                                         'extension': extension})

    def test_an_address_of_the_other_family(self) -> None:
        # RFC 5837 section 4.2: the AFI of the datagram the message answers, IPv6 here.
        from pcapkit.protocols.internet.icmp.data import InterfaceInformationObject
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            item = parse(error(structure(by_address(2, V6.packed)))).info.extension.objects[0]
        self.assertIsInstance(item, InterfaceInformationObject)
        self.assertEqual((item.address.afi, item.address.address, messages), (2, V6, []))
        other = ('ICMPv6: [ClassNum 2] invalid IP Address Sub-Object AFI: 1, not the family of the datagram the '
                 'message answers')
        packet = error(structure(by_address(1, bytes.fromhex('0a000001'))))
        for value in VALUES:
            expected = [] if value in ('wireshark', 'scapy') else [other]
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                parse(packet)
            self.assertEqual(messages, expected)
        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(other)}$'):
            ICMPv6.from_fields(type=3, code=0, body={'data': QUOTED, 'extension': {'objects': [
                {'class_num': 2, 'address': {'address': '10.0.0.1'}}]}})

    def test_an_object_out_of_scope_is_not_decoded(self) -> None:
        # RFC 8335 section 2.1 appends the Interface Identification Object to an Extended Echo Request alone.
        from pcapkit.protocols.internet.icmp.data import UnknownObject

        with collect_protocol_warnings() as messages:
            objects = parse(error(structure(BY_NAME), kind=1)).info.extension.objects
        self.assertEqual((objects, messages), ((UnknownObject(length=8, class_num=3, c_type=1, data=b'eth0'),), []))


#: Case -> an Extended Echo Request breaking a rule of RFC 8335 section 2, and what a
#: parse warns of unset; Wireshark checks none of them, and neither dpkt nor Scapy reads
#: the structure.
PROBE_RULES = {
    'no structure': (probe(), f'{PROBE} invalid format: no extension structure identifies the probed interface'),
    'two identifications': (probe(structure(BY_NAME, BY_NAME)), f'{PROBE} invalid extension structure: 2 Interface '
                            'Identification Objects, not exactly one'),
    'an MPLS object alone': (probe(structure(MPLS)), f'{PROBE} invalid extension structure: 0 Interface '
                             'Identification Objects, not exactly one'),
    'L bit clear': (probe(structure(BY_NAME), local=False), f'{PROBE} invalid extension structure: L bit clear, but '
                    'the Interface Identification Object identifies no interface by address'),
}


class EchoTests(unittest.TestCase):
    """The Extended Echo Request and Reply."""

    def test_a_probe_reads_and_makes_its_identification(self) -> None:
        from pcapkit.protocols.internet.icmp.data import InterfaceIdentificationByAddress
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = probe(structure(obj(3, 3, bytes.fromhex('0002' '10' '00') + V6.packed)), local=False)
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
        info, item = layer.info, layer.info.extension.objects[0]
        self.assertIsInstance(item, InterfaceIdentificationByAddress)
        self.assertEqual((info.id, info.seq, info.reserved, info.local, info.data, item.afi, item.address, messages),
                         (0x1234, 1, 0, False, b'', 2, V6.packed, []))
        self.assertEqual((ICMPv6.from_data(info).data.hex(), construct(layer).data.hex()), (packet.hex(), packet.hex()))
        made = ICMPv6.from_fields(type=160, code=0, body={'id': 0x1234, 'seq': 1, 'extension': {
            'checksum': b'\x00\x00', 'objects': [{'class_num': 3, 'address': str(V6)}]}})
        self.assertEqual(made.data.hex(), packet.hex())

    def test_each_probe_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, message) in PROBE_RULES.items():
            for value in VALUES:
                expected = [] if value == 'wireshark' else [message]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(message)}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_a_probe_with_both_a_structure_and_its_octets_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, re.escape(f'{PROBE} both an extension structure and the octets '
                                                             'in its place given')):
            ICMPv6.from_fields(type=160, code=0, body={'extension': {'objects': [{'class_num': 3, 'name': 'eth0'}]},
                                                       'data': BY_NAME})

    def test_a_reply_reads_its_state_and_bits_and_keeps_what_follows(self) -> None:
        # RFC 8335 section 3: State, two reserved bits, then the A, 4 and 6 bits; nothing after them.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for flags, data, fields, warned in (
                (0b001_00_101, b'', (1, 0, True, False, True), []),
                # reserved bits set, which Wireshark builds silently (#3808)
                (0b100_11_010, b'\xab\xcd', (4, 3, False, True, False),
                 ['ICMPv6: [TypeNo 161] invalid reserved: reserved bits 0x3, not 0']),
        ):
            packet = bytes([161, 2, 0, 0, 0x12, 0x34, 1, flags]) + data
            with self.subTest(flags=bin(flags)):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    info = layer.info
                    self.assertEqual((info.code, info.id, info.seq, info.state, info.reserved, info.active, info.ipv4,
                                      info.ipv6, info.data), (2, 0x1234, 1, *fields, data))
                    self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
                    with mimic('wireshark' if warned else None):
                        self.assertEqual(construct(layer).data.hex(), packet.hex())
                self.assertEqual(messages, warned * 2)
        made = ICMPv6.from_fields(type=161, code=0, body={'id': 0x1234, 'seq': 1, 'active': True, 'ipv6': True})
        self.assertEqual(made.data.hex(), bytes([161, 0, 0, 0, 0x12, 0x34, 1, 0b000_00_101]).hex())

    def test_a_value_past_its_field_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, field, value, name in ((161, 'state', 8, 'state'), (161, 'reserved', 4, 'reserved bits'),
                                         (161, 'seq', 256, 'sequence number'), (160, 'reserved', 128, 'reserved bits'),
                                         (160, 'id', 1 << 16, 'identifier')):
            with self.subTest(type=kind, field=field), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv6: invalid {name}: {value!r}")}$'):
                ICMPv6.from_fields(type=kind, code=0, body={field: value, 'data': b'\x00\x00\x00\x00'})


class MobilityTests(unittest.TestCase):
    """The Experimental Mobility message, its body by its subtype."""

    def test_each_body_reads_rebuilds_and_is_made(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        source, router = ipaddress.ip_address('2001:db8::1'), ipaddress.ip_address('2001:db8::2')
        for case, packet, body, kind in (
                # A CARD Request: Type 138, Length 1, Version 1 and the C flag, Sequence Number 1
                # (RFC 4066 section 5.1.2.1).
                ('CARD', mobility(0, bytes.fromhex('8a' '01' '2800' '00000001')),
                 {'options': [{'type': 138, 'c': True, 'sequence': 1}]}, data.CARDMessage),
                # A CTAR of IPv6 addresses, the V flag clear, asking for an acknowledgement
                # (RFC 4067 section 2.5.1).
                ('CXTP', mobility(1, bytes.fromhex('21' '40' '002c') + source.packed + router.packed
                                  + bytes.fromhex('00000001' '01020304')),
                 {'type': 1, 'a': True, 'previous_address': str(source), 'ar_address': str(router), 'sequence': 1,
                  'token': bytes.fromhex('01020304')}, data.CTARMessage),
        ):
            with self.subTest(case=case):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                info = layer.info
                self.assertEqual((info.subtype, info.reserved, type(info.body), info.data, messages),
                                 (packet[4], b'\x00\x00\x00', kind, b'', []))
                self.assertEqual((ICMPv6.from_data(info).data.hex(), construct(layer).data.hex()),
                                 (packet.hex(), packet.hex()))
                made = ICMPv6.from_fields(type=150, code=0, body={'subtype': packet[4], 'body': body})
                self.assertEqual(made.data.hex(), packet.hex())

    def test_a_subtype_not_decoded_keeps_its_octets(self) -> None:
        # RFC 4068 sections 6.1 and 6.2 lay out subtypes 2 to 5, which no reader is registered for.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = mobility(5, bytes(8))
        with collect_protocol_warnings() as messages:
            info = parse(packet).info
        self.assertEqual((info.subtype, info.body, info.data, messages), (5, None, bytes(8), []))
        self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
        made = ICMPv6.from_fields(type=150, code=0, body={'subtype': 5, 'reserved': b'abc', 'data': bytes(8)})
        self.assertEqual(made.data.hex(), (bytes([150, 0, 0, 0, 5]) + b'abc' + bytes(8)).hex())

    def test_a_reserved_field_of_another_width_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (b'\x00\x00', b'\x00' * 4):
            with self.subTest(width=len(value)), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv6: invalid reserved octets: must be 3 octets, not {value!r}")}$'):
                ICMPv6.from_fields(type=150, code=0, body={'subtype': 5, 'reserved': value})


class CutTests(unittest.TestCase):
    """A message decodes its field whole; cut short, it decodes nothing past the cut and rebuilds as captured."""

    def test_each_message_cut_behind_ipv6_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, packet, name in (('extension', error(structure(MPLS)), 'extension'),
                                   ('probe', probe(structure(BY_NAME)), 'extension'),
                                   ('reply', bytes([161, 0, 0, 0, 0x12, 0x34, 1, 5]), 'active'),
                                   ('mobility', mobility(0, bytes.fromhex('8a' '01' '2800' '00000001')), 'body')):
            whole = ipv6(packet, len(packet))
            with self.subTest(case=case, cut=None):
                self.assertTrue(IPv6(io.BytesIO(whole), len(whole)).payload.info.get(name))
            for cut in sorted({*range(4, 9), len(packet) - 1} - {len(packet)}):
                part = packet[:cut]
                frame = ipv6(part, len(packet))
                with self.subTest(case=case, cut=cut):
                    with collect_protocol_warnings() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertIsInstance(layer, ICMPv6)
                    self.assertEqual((rebuilt.data.hex(), messages), (part.hex(), []))
                    self.assertFalse(layer.info.get(name))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """The rows of the ICMP page that the installed Scapy backs."""

    def test_the_installed_scapy_reads_a_structure_at_octet_136_whatever_the_attribute(self) -> None:
        from scapy.layers.inet6 import ICMPv6DestUnreach

        packet = error(structure(MPLS), kind=1, words=7, field=FIELD)
        self.assertEqual((ICMPv6DestUnreach(packet).length, ICMPv6DestUnreach(packet).ext.version), (7, 2))
        with mimic('scapy'), collect_protocol_warnings() as messages:
            info = parse(packet).info
        self.assertEqual((info.datagram_length, info.extension, messages), (7, None, []))

    def test_the_installed_scapy_reads_no_probe(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        packet, message = PROBE_RULES['two identifications']
        self.assertIsInstance(IPv6(ipv6(packet, len(packet))).payload, Raw)
        with mimic('scapy'), collect_protocol_warnings() as messages:
            parse(packet)
        self.assertEqual(messages, [message])


if __name__ == '__main__':
    unittest.main()
