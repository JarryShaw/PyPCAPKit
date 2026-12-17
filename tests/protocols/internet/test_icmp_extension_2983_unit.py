# -*- coding: utf-8 -*-
"""The ICMP Extension Structure on the ICMP base, read and made through ICMPv4. C.f. #2983.

RFC 4884 sections 4.1 to 4.3 give Destination Unreachable, Time Exceeded and Parameter
Problem a length attribute counting their original datagram field in words, and
sections 7 and 8 lay out the structure after it; RFC 4950, RFC 5837 and RFC 8335 lay
out its objects. Each rule here is a value rule (#3234): unset, a parse warns and reads
on, a rebuild warns and gives the octets back, and a construction is refused. Under
``PCAPKIT_MIMIC`` a value reads and builds silently where its engine does, as the Mimic
Mode table of the ICMP page has it; the length attribute places the structure under
every value.

"""
from __future__ import annotations

import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, collect_protocol_warnings, collect_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPv4 header (protocol UDP) and the first eight octets of its payload, then that
#: datagram zero-padded to the 128 octets an extension follows (RFC 4884 section 4.1).
QUOTED = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')
FIELD = QUOTED + bytes(100)


def obj(class_num: int, c_type: int, payload: bytes) -> bytes:
    """An extension object: its length, Class-Num and C-Type, then ``payload`` (RFC 4884 section 8)."""
    return (4 + len(payload)).to_bytes(2, 'big') + bytes([class_num, c_type]) + payload


def structure(*objects: bytes, version: int = 2, reserved: int = 0) -> bytes:
    """An extension structure: version, reserved bits, a zero checksum, then ``objects`` (RFC 4884 section 7)."""
    return bytes([version << 4 | reserved >> 8, reserved & 0xFF]) + bytes(2) + b''.join(objects)


def error(extension: bytes, *, kind: int = 11, words: int = 32, field: bytes = FIELD) -> bytes:
    """An ICMPv4 error message of ``kind``, code 0 and a zero checksum, its length attribute ``words``."""
    return bytes([kind, 0, 0, 0, 0, words, 0, 0]) + field + extension


def probe(extension: bytes = b'', *, local: bool = True) -> bytes:
    """An Extended Echo Request: identifier 0x1234, sequence number 1 and the L bit (RFC 8335 section 2)."""
    return bytes([42, 0, 0, 0, 0x12, 0x34, 1, int(local)]) + extension


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


#: An MPLS Label Stack Object of one entry: label 16, S set, TTL 1 (RFC 4950 section 5).
MPLS = obj(1, 1, bytes.fromhex('00010101'))
#: An Interface Information Object of the incoming interface by ifIndex 7 (RFC 5837
#: section 4.1), and an Extended one (draft-mitchell-intarea-rfc5837bis-02 section 5.1).
IFINDEX, EXTENDED = obj(2, 0x08, (7).to_bytes(4, 'big')), obj(7, 0x08, (7).to_bytes(4, 'big'))
#: An Interface Identification Object by name (RFC 8335 section 2.1).
BY_NAME = obj(3, 1, b'eth0')

TE, PROBE, IIO, II = 'ICMPv4: [TypeNo 11]', 'ICMPv4: [TypeNo 42]', 'ICMPv4: [ClassNum 3]', 'ICMPv4: [ClassNum 2]'
PIECES = f'{PROBE} [ClassNum 3] invalid format: the pieces its C-Type 0x02 lays out run past its length of 6'

#: Case -> the message, what a parse warns of unset and under ``dpkt``, which reads no
#: structure, and what it warns of under each value that differs.
RULES = {
    'version 1': (error(structure(MPLS, version=1)), [f'{TE} invalid extension version: 1, not 2'],
                  {'wireshark': [], 'scapy': []}),
    'version 3 after a probe': (probe(structure(BY_NAME, version=3)), [f'{PROBE} invalid extension version: 3, not 2'],
                                {'wireshark': []}),
    'reserved bits': (error(structure(MPLS, reserved=1)), [f'{TE} invalid extension reserved bits: 0x001, not 0'],
                      {'wireshark': [], 'scapy': []}),
    'object length': (error(structure(obj(200, 0, b'\x01\x02'))),
                      [f'{TE} invalid extension object length: 6, not a multiple of 4'],
                      {'wireshark': [], 'scapy': []}),
    'no object': (error(structure()), [f'{TE} invalid extension structure: no object'], {'wireshark': [], 'scapy': []}),
    'a role twice': (error(structure(IFINDEX, IFINDEX)), [f'{TE} [ClassNum 2] two objects of role 0'],
                     {'wireshark': [], 'scapy': []}),
    # Neither engine decodes an Extended Interface Information Object.
    'an extended role twice': (error(structure(EXTENDED, EXTENDED)), [f'{TE} [ClassNum 7] two objects of role 0'], {}),
    'pieces past the object': (error(structure(obj(2, 0x08, b''))),
                               [f'{TE} [ClassNum 2] invalid format: the pieces its C-Type 0x08 lays out run past its '
                                'length of 4'], {'wireshark': []}),
    # Wireshark reads an Interface Identification Object on past its end.
    'pieces past an identification': (probe(structure(obj(3, 2, b'\x00\x07'))),
                                      [f'{PROBE} invalid extension object length: 6, not a multiple of 4', PIECES],
                                      {'wireshark': [PIECES]}),
    'index length': (probe(structure(obj(3, 2, bytes(8)))),
                     [f'{IIO} invalid Interface Identification Object length: 12, not 8 for an index'],
                     {'wireshark': []}),
    'address length': (probe(structure(obj(3, 3, bytes.fromhex('0001' '08' '00' '0a000001')))),
                       [f'{IIO} invalid Address Length: 8, past the 4 octet(s) of the address'], {'wireshark': []}),
    # Scapy reads the sub-objects after an AFI other than 1 and 2 from its address.
    'AFI 3': (error(structure(obj(2, 0x04, bytes.fromhex('0003' '0000' '0a000001')))),
              [f'{II} invalid IP Address Sub-Object AFI: 3, not 1 or 2'], {'wireshark': []}),
    'AFI of the other family': (error(structure(obj(2, 0x04, bytes.fromhex('0002' '0000') + bytes(15) + b'\x01'))),
                                [f'{II} invalid IP Address Sub-Object AFI: 2, not the family of the datagram the '
                                 'message answers'], {'wireshark': [], 'scapy': []}),
    'name length': (error(structure(obj(2, 0x02, b'\x05eth0' + bytes(3)))),
                    [f'{II} invalid Name Sub-Object length: 5, not a multiple of 4 from 4 to 64'],
                    {'wireshark': [], 'scapy': []}),
    # Wireshark flags a zero.
    'zero name length': (error(structure(obj(2, 0x02, bytes(4)))),
                         [f'{II} invalid Name Sub-Object length: 0, not a multiple of 4 from 4 to 64'], {'scapy': []}),
    'extended name length': (error(structure(obj(7, 0x02, b'\x05eth0' + bytes(3)))),
                             ['ICMPv4: [ClassNum 7] invalid Name Sub-Object length: 5, not a multiple of 4 from 4 to '
                              '64'], {}),
    'extended AFI 3': (error(structure(obj(7, 0x04, bytes.fromhex('0003' '0000' '0a000001')))),
                       ['ICMPv4: [ClassNum 7] invalid IP Address Sub-Object AFI: 3, not 1 or 2'], {}),
    'node AFI 3': (error(structure(obj(5, 0x04, bytes.fromhex('0003' '0000' '0a000001')))),
                   ['ICMPv4: [ClassNum 5] invalid IP Address Sub-Object AFI: 3, not 1 or 2'], {}),
    'no structure': (probe(), [f'{PROBE} invalid format: no extension structure identifies the probed interface'],
                     {'wireshark': []}),
    'two identifications': (probe(structure(BY_NAME, BY_NAME)),
                            [f'{PROBE} invalid extension structure: 2 Interface Identification Objects, not exactly '
                             'one'], {'wireshark': []}),
    'L bit clear': (probe(structure(BY_NAME), local=False),
                    [f'{PROBE} invalid extension structure: L bit clear, but the Interface Identification Object '
                     'identifies no interface by address'], {'wireshark': []}),
}


class ICMPExtensionTests(unittest.TestCase):
    """The structure after an original datagram field or an Extended Echo Request."""

    def test_each_error_reads_and_rebuilds_its_extension(self) -> None:
        from pcapkit.protocols.internet.icmp.data import LabelStackEntry, MPLSLabelStackObject, UnknownObject
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        stack = MPLSLabelStackObject(length=8, class_num=1, c_type=1,
                                     entries=(LabelStackEntry(label=16, exp=0, s=True, ttl=1),))
        # RFC 4950 section 5 appends the object to the first two alone.
        for kind, expected in ((3, stack), (11, stack),
                               (12, UnknownObject(length=8, class_num=1, c_type=1, data=MPLS[4:]))):
            packet = error(structure(MPLS), kind=kind)
            for value in VALUES:
                with self.subTest(type=kind, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                        rebuilt = ICMPv4.from_data(layer.info)
                    info = layer.info
                    self.assertEqual((info.datagram_length, info.data, info.extension.version,
                                      info.extension.reserved, info.extension.checksum, messages),
                                     (32, FIELD, 2, 0, b'\x00\x00', []))
                    self.assertEqual((info.extension.objects, rebuilt.data.hex()), ((expected,), packet.hex()))

    def test_a_construction_pads_and_counts_the_field(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        mapping = {'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}
        made = ICMPv4.from_fields(type=11, code=0, checksum=b'\x00\x00',
                                  body={'data': QUOTED, 'extension': {'checksum': b'\x00\x00', 'objects': [mapping]}})
        self.assertEqual(made.data.hex(), error(structure(MPLS)).hex())
        # A None checksum is computed (RFC 4884 section 7): the structure sums to all ones.
        made = ICMPv4.from_fields(type=11, code=0, checksum=b'\x00\x00',
                                  body={'data': QUOTED, 'extension': {'objects': [mapping]}})
        octets = made.data[8 + 128:]
        total = sum(int.from_bytes(octets[i:i + 2], 'big') for i in range(0, len(octets), 2))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        self.assertEqual((octets[4:].hex(), total), (MPLS.hex(), 0xFFFF))
        # With no extension the attribute is zero and the field is not padded.
        made = ICMPv4.from_fields(type=11, code=0, checksum=b'\x00\x00', body={'data': QUOTED})
        self.assertEqual(made.data.hex(), (bytes([11, 0, 0, 0, 0, 0, 0, 0]) + QUOTED).hex())

    def test_a_zero_attribute_reads_no_extension(self) -> None:
        # RFC 4884 section 5.4: a zero length attribute says there is no extension.
        packet = error(b'', kind=3, words=0, field=FIELD + structure(MPLS))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                info = parse(packet).info
            self.assertEqual((info.datagram_length, info.data, info.extension, messages),
                             (0, FIELD + structure(MPLS), None, []))

    def test_the_length_attribute_places_the_structure_under_every_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        past = f'{TE} invalid length attribute: 60 words, past the 140 octet(s) of the original datagram field'
        built = f'{TE} invalid length attribute: 60 words, for an original datagram field of 140 octet(s)'
        packet = error(b'', words=60, field=FIELD + structure(MPLS))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((layer.info.data, layer.info.extension, messages),
                                 (FIELD + structure(MPLS), None, [past]))
                with collect_protocol_warnings() as messages:
                    again = ICMPv4.from_data(layer.info)
                self.assertEqual((again.data.hex(), messages), (packet.hex(), [built, past]))
                with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                    construct(layer)

    def test_an_attribute_short_of_128_octets_places_no_structure(self) -> None:
        # RFC 4884 section 5.1: a structure begins 128 octets or more into the field, so the octets after an
        # attribute counting fewer stay in it. Wireshark and Scapy check no attribute, and read it silently.
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for case, packet, words, field in (
                # A Port Unreachable whose attribute counts 8 of the 28 octets it quotes.
                ('36 octets', bytes([3, 3, 0, 0, 0xAA, 2, 0, 0]) + QUOTED, 2, QUOTED),
                ('a structure after 32 octets', error(structure(MPLS), words=8, field=QUOTED + bytes(4)), 8,
                 QUOTED + bytes(4) + structure(MPLS)),
        ):
            name = f'ICMPv4: [TypeNo {packet[0]}] invalid length attribute: {words} words'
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
                        again = ICMPv4.from_data(info)
                    self.assertEqual((again.data.hex(), messages), (packet.hex(), [built, short] if strict else []))
                    if strict:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(built)}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_a_structure_after_a_field_short_of_128_octets_is_refused(self) -> None:
        # RFC 4884 section 3: no parse reads the structure back from where such an attribute places it.
        from pcapkit.protocols.internet.icmp.data import Extension
        from pcapkit.protocols.internet.icmpv4.data import TimeExceeded
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        entry = {'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}
        extension = parse(error(structure(MPLS))).info.extension
        self.assertIsInstance(extension, Extension)
        model = TimeExceeded(type=11, code=0, checksum=b'\x00\x00', length=52, unused=b'\x00', datagram_length=8,
                             unused_2=b'\x00\x00', data=QUOTED + bytes(4), extension=extension)
        message = (f'{TE} invalid length attribute: 8 words before an extension, short of the 128 octets of original '
                   'datagram it follows')
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    ICMPv4.from_fields(type=11, code=0, body={'data': QUOTED + bytes(4), 'datagram_length': 8,
                                                              'extension': {'objects': [entry]}})
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    ICMPv4.from_data(model)

    def test_each_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, strict, loose) in RULES.items():
            for value in VALUES:
                expected = loose.get(value, strict)  # type: ignore[call-overload]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(expected[0])}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_what_each_rule_reads(self) -> None:
        from pcapkit.protocols.internet.icmp import data

        for case, packet, kinds in (
                ('pieces past the object', RULES['pieces past the object'][0], (data.UnknownObject,)),
                ('index length', RULES['index length'][0], (data.UnknownObject,)),
                ('address length', RULES['address length'][0], (data.InterfaceIdentificationByAddress,)),
                ('AFI 3', RULES['AFI 3'][0], (data.UnknownObject,)),
                ('extended AFI 3', RULES['extended AFI 3'][0], (data.UnknownObject,)),
                ('node AFI 3', RULES['node AFI 3'][0], (data.UnknownObject,)),
                ('AFI of the other family', RULES['AFI of the other family'][0], (data.InterfaceInformationObject,)),
                ('two identifications', RULES['two identifications'][0], (data.InterfaceIdentificationByName,) * 2),
        ):
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value), collect_protocol_warnings():
                    objects = parse(packet).info.extension.objects
                self.assertEqual(tuple(type(item) for item in objects), kinds)

    def test_wireshark_decodes_no_object_past_an_unknown_version(self) -> None:
        from pcapkit.protocols.internet.icmp import data

        packet = error(structure(MPLS, version=3))
        for value, kinds, messages in (
                (None, (data.MPLSLabelStackObject,), [f'{TE} invalid extension version: 3, not 2']),
                # dissect_icmp_extension returns before reading any object (#3809).
                ('wireshark', (), []),
                ('dpkt', (data.MPLSLabelStackObject,), [f'{TE} invalid extension version: 3, not 2']),
                ('scapy', (data.MPLSLabelStackObject,), []),
        ):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = parse(packet)
                self.assertEqual((tuple(type(item) for item in layer.info.extension.objects), caught),
                                 (kinds, messages))
                self.assertEqual(layer.info.extension.get('data'), MPLS if value == 'wireshark' else None)
                self.assertEqual(construct(layer).data.hex() if not messages else None,
                                 None if messages else packet.hex())

    def test_a_probe_reads_its_identification(self) -> None:
        from pcapkit.protocols.internet.icmp.data import InterfaceIdentificationByAddress

        address = probe(structure(obj(3, 3, bytes.fromhex('0001' '04' '00' '0a000001'))), local=False)
        with collect_protocol_warnings() as messages:
            info = parse(address).info
        item = info.extension.objects[0]
        self.assertIsInstance(item, InterfaceIdentificationByAddress)
        self.assertEqual((info.id, info.seq, info.local, item.afi, item.address_length, item.address, messages),
                         (0x1234, 1, False, 1, 4, b'\x0a\x00\x00\x01', []))

    def test_each_object_reads_rebuilds_and_is_made(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        address = data.AddressSubObject(afi=1, reserved=b'\x00\x00', address=ipaddress.ip_address('10.0.0.1'))
        # A name is padded with ASCII NUL to a multiple of 4 octets with its length (RFC 5837 section 4.3).
        pieces = bytes.fromhex('0001' '0000' '0a000001') + b'\x08eth0' + bytes(3)
        for case, packet, mapping, expected in (
                # RFC 5837 section 4.1: role 1 and every piece, in C-Type order.
                ('interface information', error(structure(obj(2, 0x4F, (7).to_bytes(4, 'big') + pieces
                                                              + (1500).to_bytes(4, 'big')))),
                 {'class_num': 2, 'role': 1, 'if_index': 7, 'address': {'address': '10.0.0.1'},
                  'name': {'name': 'eth0'}, 'mtu': 1500},
                 data.InterfaceInformationObject(length=28, class_num=2, c_type=0x4F, role=1, reserved_1=0,
                                                 reserved_2=0, if_index=7, address=address,
                                                 name=data.NameSubObject(length=8, name=b'eth0' + bytes(3)),
                                                 mtu=1500, data=b'')),
                # draft-fenner-intarea-extended-icmp-hostid-01 section 3.1.
                ('node identification', error(structure(obj(5, 0x06, pieces[:8] + b'\x08node' + bytes(3)))),
                 {'class_num': 5, 'address': '10.0.0.1', 'name': 'node'},
                 data.NodeIdentificationObject(length=20, class_num=5, c_type=0x06, reserved=0, reserved_2=0,
                                               address=address, name=data.NameSubObject(length=8,
                                                                                        name=b'node' + bytes(3)),
                                               data=b'')),
                # draft-mitchell-intarea-rfc5837bis-02 section 5.1: a 4-bit role.
                ('extended interface information', error(structure(obj(7, 0x28, (7).to_bytes(4, 'big')))),
                 {'class_num': 7, 'role': 2, 'if_index': 7},
                 data.ExtendedInterfaceInformationObject(length=8, class_num=7, c_type=0x28, role=2, if_index=7,
                                                         address=None, name=None, mtu=None, data=b'')),
                # RFC 8335 section 2.1.
                ('identification by index', probe(structure(obj(3, 2, (7).to_bytes(4, 'big')))),
                 {'class_num': 3, 'if_index': 7},
                 data.InterfaceIdentificationByIndex(length=8, class_num=3, c_type=2, if_index=7)),
                ('identification by address', probe(structure(obj(3, 3, bytes.fromhex('0001' '04' '00' '0a000001')))),
                 {'class_num': 3, 'address': '10.0.0.1'},
                 data.InterfaceIdentificationByAddress(length=12, class_num=3, c_type=3, afi=1, address_length=4,
                                                       reserved=0, address=b'\x0a\x00\x00\x01')),
                ('identification by address and its AFI',
                 probe(structure(obj(3, 3, bytes.fromhex('0001' '04' '00' '0a000001')))),
                 {'class_num': 3, 'afi': 1, 'address': '10.0.0.1'},
                 data.InterfaceIdentificationByAddress(length=12, class_num=3, c_type=3, afi=1, address_length=4,
                                                       reserved=0, address=b'\x0a\x00\x00\x01')),
                ('identification by octets', probe(structure(obj(3, 3, bytes.fromhex('0001' '03' '00' '0a000000')))),
                 {'class_num': 3, 'afi': 1, 'address': b'\x0a\x00\x00'},
                 data.InterfaceIdentificationByAddress(length=12, class_num=3, c_type=3, afi=1, address_length=3,
                                                       reserved=0, address=b'\x0a\x00\x00\x00')),
                # A Class-Num IANA has not assigned (RFC 4884 section 8).
                ('a class not decoded', error(structure(obj(200, 0, b'abcd'))), {'class_num': 200, 'data': b'abcd'},
                 data.UnknownObject(length=8, class_num=200, c_type=0, data=b'abcd')),
                # RFC 4950 section 5 lays out C-Type 1 alone, and RFC 8335 section 2.1 C-Types 1 to 3.
                ('an MPLS C-Type not laid out', error(structure(obj(1, 2, MPLS[4:]))), None,
                 data.UnknownObject(length=8, class_num=1, c_type=2, data=MPLS[4:])),
                ('an identification C-Type not laid out', probe(structure(obj(3, 4, bytes(4)))), None,
                 data.UnknownObject(length=8, class_num=3, c_type=4, data=bytes(4))),
        ):
            with self.subTest(case=case):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv4.from_data(layer.info)
                self.assertEqual((layer.info.extension.objects, messages), ((expected,), []))
                self.assertEqual((rebuilt.data.hex(), construct(layer).data.hex()), (packet.hex(), packet.hex()))
                if mapping is not None:
                    body = ({'id': 0x1234, 'seq': 1, 'local': True} if packet[0] == 42 else {'data': QUOTED})
                    made = ICMPv4.from_fields(type=packet[0], code=0, checksum=b'\x00\x00', body=dict(
                        body, extension={'checksum': b'\x00\x00', 'objects': [mapping]}))
                    self.assertEqual(made.data.hex(), packet.hex())

    def test_a_construction_refuses_what_it_cannot_make(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        entry = {'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}
        for case, kind, body, message in (
                ('a label stack entry', 11, {'objects': [{'class_num': 1, 'entries': [5]}]},
                 '[ClassNum 1] invalid label stack entry: 5'),
                ('an address as octets with no AFI', 42, {'objects': [{'class_num': 3, 'address': bytes(4)}]},
                 '[ClassNum 3] no AFI for an address given as octets'),
                ('no identification', 42, {'objects': [{'class_num': 3}]},
                 '[ClassNum 3] invalid Interface Identification Object: C-Type None with no name, index or address '
                 'it lays out'),
                ('a C-Type without its piece', 42, {'objects': [{'class_num': 3, 'c_type': 2, 'name': 'eth0'}]},
                 '[ClassNum 3] invalid Interface Identification Object: C-Type 2 with no name, index or address '
                 'it lays out'),
                ('an AFI not the address family', 11, {'objects': [{'class_num': 2, 'address': {
                    'afi': 2, 'address': '10.0.0.1'}}]}, '[ClassNum 2] invalid AFI: 2, not 1 for an IPv4 address'),
                ('an AFI not the probed address family', 42, {'objects': [{'class_num': 3, 'afi': 1,
                                                                            'address': '2001:db8::1'}]},
                 '[ClassNum 3] invalid AFI: 1, not 2 for an IPv6 address'),
                ('an object with no Class-Num', 11, {'objects': [{'entries': []}]},
                 '[TypeNo 11] extension object has no class_num'),
                ('an object', 11, {'objects': [5]}, '[TypeNo 11] invalid extension object: 5'),
                # RFC 4950 section 5 appends the MPLS Label Stack Object to Time Exceeded and Destination Unreachable.
                ('an object out of scope', 12, {'objects': [entry]},
                 '[TypeNo 12] [ClassNum 1] extension object not appended to this message type by its specification'),
                ('a structure', 11, 5, '[TypeNo 11] invalid extension: 5'),
        ):
            fields = {'id': 0x1234, 'seq': 1, 'local': True} if kind == 42 else {'data': QUOTED}
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError,
                                                                re.escape(f'ICMPv4: {message}') + '$'):
                ICMPv4.from_fields(type=kind, code=0, body=dict(fields, extension=body))
        # RFC 4884 section 5.4: a zero length attribute says there is no extension.
        with self.assertRaisesRegex(ProtocolError, re.escape(f'{TE} invalid length attribute: 0 words before an '
                                                             'extension, which a zero says there is none of')):
            ICMPv4.from_fields(type=11, code=0, body={'data': QUOTED, 'datagram_length': 0,
                                                      'extension': {'objects': [entry]}})

    def test_a_malformed_structure_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for case, packet, message in (
                ('no header', error(b'\x20\x00'),
                 f'{TE} invalid format: 2 octet(s) past the original datagram hold no extension header'),
                ('an object short of its header', error(structure(b'\x00\x00\x01\x01')),
                 f'{TE} invalid format: extension object length 0, short of its header or past the 4 octet(s) left'),
                ('an object past the structure', error(structure(b'\x00\x10\x01\x01' + MPLS[4:])),
                 f'{TE} invalid format: extension object length 16, short of its header or past the 8 octet(s) '
                 'left'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                parse(packet)

    def test_the_structure_checksum_under_verification(self) -> None:
        from unittest import mock

        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities import config

        objects = [{'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]}]
        # RFC 4884 section 7: the one's complement sum, an all-zeros value for none.
        for case, checksum, status, messages in (
                ('computed', None, ChecksumStatus.VALID, []),
                ('wrong', b'\x12\x34', ChecksumStatus.INVALID,
                 ['ICMPv4 extension: checksum 0x1234 is wrong; 0xddf4 expected']),
                ('none', b'\x00\x00', ChecksumStatus.NOT_COMPUTED, []),
        ):
            # The message checksum is computed over the structure as made.
            packet = ICMPv4.from_fields(type=11, code=0, body={'data': QUOTED, 'extension': {
                'checksum': checksum, 'objects': objects}}).data
            with self.subTest(case=case), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                with collect_warnings() as caught:
                    info = parse(packet).info
                self.assertEqual((info.extension.checksum_status, caught), (status, messages))
                with collect_warnings() as caught:
                    rebuilt = ICMPv4.from_data(info)
                self.assertEqual((rebuilt.data.hex(), caught), (packet.hex(), messages))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_checks_none_of_the_rules_it_reads_silently(self) -> None:
        from scapy.layers.inet import ICMP

        for case in ('version 1', 'reserved bits', 'a role twice', 'name length', 'AFI of the other family'):
            packet = RULES[case][0]
            with self.subTest(case=case):
                extension = ICMP(packet).ext
                self.assertEqual((extension.version, type(extension.payload).__name__),
                                 (1 if case == 'version 1' else 2, 'ICMPExtension_InterfaceInformation'
                                  if case not in ('version 1', 'reserved bits') else 'ICMPExtension_Object'))
                with mimic('scapy'), collect_protocol_warnings() as messages:
                    info = parse(packet).info
                self.assertEqual((info.extension.version, messages), (extension.version, []))
        # It reads no structure after a probe, so a rule there is as unset.
        self.assertIsNone(getattr(ICMP(probe(structure(BY_NAME))), 'ext', None))
        with mimic('scapy'), collect_protocol_warnings() as messages:
            parse(RULES['version 3 after a probe'][0])
        self.assertEqual(messages, RULES['version 3 after a probe'][1])

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_reads_an_attribute_short_of_128_octets_silently(self) -> None:
        from scapy.layers.inet import ICMP

        packet = bytes([3, 3, 0, 0, 0xAA, 2, 0, 0]) + QUOTED
        self.assertEqual((ICMP(packet).length, ICMP(packet).ext), (2, None))
        with mimic('scapy'), collect_protocol_warnings() as messages:
            info = parse(packet).info
        self.assertEqual((info.datagram_length, info.data, info.extension, messages), (2, QUOTED, None, []))


if __name__ == '__main__':
    unittest.main()
