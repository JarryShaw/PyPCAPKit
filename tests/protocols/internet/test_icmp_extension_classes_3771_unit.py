# -*- coding: utf-8 -*-
"""ICMP extension classes 4 and 6 and the CARD MN-AR signature option, read and made. C.f. #3771.

RFC 8883 section 3.1 lays out the Extended Information Object, appended to an ICMPv6
Destination Unreachable of Code 8, and draft-ietf-6man-icmpv6-reflection-19 section 5
the Reflect All Object, the only object of an ICMPv6 Extended Echo Request's structure.
RFC 4066 section 6.3 lays out the IPv4 CARD option 137 as SEND's RSA Signature option
(RFC 3971 section 5.2). A value rule warns on a parse and a rebuild and is refused on a
construction (#3234); no engine decodes any of them, so each rule holds under every
value of ``PCAPKIT_MIMIC``, as the Mimic Mode table of the ICMP page has it.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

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
#: The same of an IPv4 datagram, padded to 128 octets (RFC 4884 section 4.1).
FIELD_4 = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000') + bytes(100)


def obj(class_num: int, c_type: int, payload: bytes) -> bytes:
    """An extension object: its length, Class-Num and C-Type, then ``payload`` (RFC 4884 section 8)."""
    return (4 + len(payload)).to_bytes(2, 'big') + bytes([class_num, c_type]) + payload


def structure(*objects: bytes) -> bytes:
    """An extension structure: version 2, zero reserved bits and checksum, then ``objects`` (RFC 4884 section 7)."""
    return bytes([0x20, 0]) + bytes(2) + b''.join(objects)


def error(extension: bytes, *, kind: int = 1, code: int = 8) -> bytes:
    """An ICMPv6 error message of ``kind``, ``code`` and a zero checksum, its length attribute 16 words."""
    return bytes([kind, code, 0, 0, 16, 0, 0, 0]) + FIELD + extension


def probe(extension: bytes, *, kind: int = 160, local: bool = True) -> bytes:
    """An Extended Echo Request of ICMP type ``kind``: identifier 0x1234, sequence number 1 and the L bit."""
    return bytes([kind, 0, 0, 0, 0x12, 0x34, 1, int(local)]) + extension


def card(kind: int, options: bytes) -> bytes:
    """A CARD message of ICMP type ``kind``, code 0 and ``options`` (RFC 4066 section 5.1.1)."""
    return bytes([kind, 0, 0, 0, 0, 0, 0, 0]) + options


def protocol(version: int) -> 'Any':
    """ICMPv4 or ICMPv6, as ``version`` says."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv4 if version == 4 else ICMPv6


def parse(packet: bytes, version: int = 6) -> 'Any':
    """``packet`` parsed on its own."""
    return protocol(version)(io.BytesIO(packet), len(packet))


def construct(layer: 'Any', version: int = 6) -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    return protocol(version).from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                                         body=layer.info)


#: An Extended Information Object of the Pointer sub-type, pointing at the quoted UDP
#: header (RFC 8883 section 3.1).
POINTER = obj(4, 1, (40).to_bytes(4, 'big'))
#: A request's Reflect All Object, its placeholder covering the IPv6, ICMPv6 and ICMP
#: Extension headers it asks back (draft-ietf-6man-icmpv6-reflection-19 section 4).
REFLECT = obj(6, 0, bytes(52))
#: An Interface Identification Object by name (RFC 8335 section 2.1).
BY_NAME = obj(3, 1, b'eth0')
#: The last CARD Reply of a reply: Type 139, Length 1, Version 1 and the L flag, Sequence
#: Number 2 (RFC 4066 section 5.1.2.2).
REPLY = bytes.fromhex('8b01' '2400' '00000002')
#: A CARD MN-AR signature option: Type 137, Length 3, Reserved, a Key Hash, then four
#: octets of Digital Signature and Padding (RFC 3971 section 5.2).
SIGNATURE = bytes([137, 3, 0, 0]) + bytes(range(16)) + b'sig\x00'

UNREACHABLE, PROBE = 'ICMPv6: [TypeNo 1]', 'ICMPv6: [TypeNo 160]'

#: Case -> the message, and what a parse warns of under every value.
RULES = {
    'pointer length': (error(structure(obj(4, 1, bytes(8)))),
                       ['ICMPv6: [ClassNum 4] invalid Extended Information Object length: 12, not 8 for a pointer']),
    'no pointer': (error(structure(obj(4, 1, b''))),
                   [f'{UNREACHABLE} [ClassNum 4] invalid format: the pieces its C-Type 0x01 lays out run past its '
                    'length of 4']),
    'reflect all among others': (probe(structure(REFLECT, BY_NAME)),
                                 [f'{PROBE} invalid extension structure: 2 objects, not a Reflect All Object alone']),
    'reflect all twice': (probe(structure(REFLECT, REFLECT)),
                          [f'{PROBE} invalid extension structure: 2 objects, not a Reflect All Object alone']),
    'a reply in a request': (probe(structure(obj(6, 1, bytes(52)))),
                             [f'{PROBE} invalid Reflect All Object: C-Type 1, not 0 for a request']),
    'an unassigned C-Type': (probe(structure(obj(6, 3, bytes(52)))),
                             [f'{PROBE} invalid Reflect All Object: C-Type 3, not 0 for a request']),
}


class ExtensionClassTests(unittest.TestCase):
    """The Extended Information and Reflect All objects."""

    def test_each_object_reads_and_rebuilds(self) -> None:
        from pcapkit.protocols.internet.icmp.data import ExtendedInformationObject, ReflectAllObject
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        reflect = ReflectAllObject(length=56, class_num=6, c_type=0, data=bytes(52))
        for case, packet, expected in (
                ('pointer', error(structure(POINTER)),
                 ExtendedInformationObject(length=8, class_num=4, c_type=1, pointer=40)),
                # A pointer may point past the octets quoted (RFC 8883 section 3.1).
                ('pointer past the quote', error(structure(obj(4, 1, (4000).to_bytes(4, 'big')))),
                 ExtendedInformationObject(length=8, class_num=4, c_type=1, pointer=4000)),
                # It stands in for the Interface Identification Object, whatever the L bit.
                ('reflection', probe(structure(REFLECT)), reflect),
                ('reflection, L bit clear', probe(structure(REFLECT), local=False), reflect),
        ):
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                        rebuilt = ICMPv6.from_data(layer.info)
                        made = construct(layer)
                    self.assertEqual((layer.info.extension.objects, messages), ((expected,), []))
                    self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_a_construction_makes_each_object(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        def make(item: 'dict[str, Any]', **body: 'Any') -> bytes:
            extension = {'checksum': b'\x00\x00', 'objects': [item]}
            return ICMPv6.from_fields(type=body.pop('type', 1), code=body.pop('code', 8), checksum=b'\x00\x00',
                                      body={**body, 'extension': extension}).data

        unreachable = {'data': QUOTED}
        request = {'type': 160, 'code': 0, 'id': 0x1234, 'seq': 1, 'local': True}
        self.assertEqual(make({'class_num': 4, 'pointer': 40}, **unreachable).hex(), error(structure(POINTER)).hex())
        self.assertEqual(make({'class_num': 4}, **unreachable).hex(), error(structure(obj(4, 1, bytes(4)))).hex())
        self.assertEqual(make({'class_num': 6, 'data': bytes(52)}, **request).hex(), probe(structure(REFLECT)).hex())
        self.assertEqual(make({'class_num': 6}, **request).hex(), probe(structure(obj(6, 0, b''))).hex())
        with self.assertRaisesRegex(ProtocolError, '^ICMPv6: invalid pointer: 4294967296$'):
            make({'class_num': 4, 'pointer': 1 << 32}, **unreachable)

    def test_a_construction_builds_the_c_type_given(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownObject
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        def make(item: 'dict[str, Any]') -> 'Any':
            return ICMPv6.from_fields(type=1, code=8, checksum=b'\x00\x00', body={'data': QUOTED, 'extension': {
                'checksum': b'\x00\x00', 'objects': [{'class_num': 4, **item}]}})

        # Another C-Type lays out no pointer, so its payload is the data given, and it reads back as not decoded.
        for item in ({'c_type': 2}, {'c_type': 2, 'data': bytes(4)}, {'c_type': 0, 'data': b'abcd'},
                     {'c_type': 255, 'data': bytes(8)}):
            c_type, payload = item['c_type'], item.get('data', b'')
            with self.subTest(item=item):
                with collect_protocol_warnings() as messages:
                    made = make(item)
                self.assertEqual((made.data.hex(), messages), (error(structure(obj(4, c_type, payload))).hex(), []))
                self.assertEqual(made.info.extension.objects,
                                 (UnknownObject(length=4 + len(payload), class_num=4, c_type=c_type, data=payload),))
        invalid = 'ICMPv6: [ClassNum 4] invalid Extended Information Object'
        for item, message in (
                ({'c_type': 2, 'pointer': 40}, f'{invalid}: a pointer for C-Type 2, which lays out none'),
                # The data follows the pointer of C-Type 1, whose length is then not 8.
                ({'data': bytes(4)}, f'{invalid} length: 12, not 8 for a pointer'),
                ({'c_type': 256}, 'ICMPv6: invalid c_type: 256'),
        ):
            with self.subTest(item=item), collect_protocol_warnings(), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(message)}$'):
                make(item)

    def test_each_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, expected) in RULES.items():
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                             f'^{re.escape(expected[0])}$'):
                        construct(layer)

    def test_what_each_rule_reads(self) -> None:
        from pcapkit.protocols.internet.icmp import data

        for case, kinds in (
                ('pointer length', (data.UnknownObject,)),
                ('no pointer', (data.UnknownObject,)),
                ('reflect all among others', (data.ReflectAllObject, data.InterfaceIdentificationByName)),
                ('a reply in a request', (data.ReflectAllObject,)),
                ('an unassigned C-Type', (data.UnknownObject,)),
        ):
            with self.subTest(case=case), collect_protocol_warnings():
                objects = parse(RULES[case][0]).info.extension.objects
            self.assertEqual(tuple(type(item) for item in objects), kinds)

    def test_another_extended_information_c_type_reads_as_not_decoded(self) -> None:
        # Sub-type 0 is reserved, and the others past 1 unassigned (RFC 8883 section 7.3).
        from pcapkit.protocols.internet.icmp.data import UnknownObject
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        payload = (40).to_bytes(4, 'big')
        for c_type in (0, 2, 255):
            packet = error(structure(obj(4, c_type, payload)))
            with self.subTest(c_type=c_type):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((layer.info.extension.objects, messages),
                                 ((UnknownObject(length=8, class_num=4, c_type=c_type, data=payload),), []))
                self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet.hex())

    def test_out_of_its_messages_an_object_is_not_decoded_or_made(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownObject
        from pcapkit.utilities.exceptions import ProtocolError

        request = {'id': 0x1234, 'seq': 1, 'local': True}
        for case, version, packet, item, messages, body in (
                ('pointer in a Time Exceeded', 6, error(structure(POINTER), kind=3), POINTER, [],
                 {'data': QUOTED}),
                ('pointer in ICMPv4', 4, bytes([3, 0, 0, 0, 0, 32, 0, 0]) + FIELD_4 + structure(POINTER), POINTER, [],
                 {'data': FIELD_4[:28]}),
                ('reflection in a Destination Unreachable', 6, error(structure(REFLECT)), REFLECT, [],
                 {'data': QUOTED}),
                # ICMPv4 reads the request for its Interface Identification Object.
                ('reflection in ICMPv4', 4, probe(structure(REFLECT), kind=42), REFLECT,
                 ['ICMPv4: [TypeNo 42] invalid extension structure: 0 Interface Identification Objects, not exactly '
                  'one'], request),
        ):
            with self.subTest(case=case):
                with collect_protocol_warnings() as caught:
                    layer = parse(packet, version)
                expected = UnknownObject(length=len(item), class_num=item[2], c_type=item[3], data=item[4:])
                self.assertEqual((layer.info.extension.objects, caught), ((expected,), messages))
                with collect_protocol_warnings() as caught:
                    rebuilt = protocol(version).from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), caught), (packet.hex(), messages))
                alias, kind, code = f'ICMPv{version}', packet[0], packet[1]
                # The Extended Information Object is scoped by the code as well.
                where = f'code {code} of this message type' if item[2] == 4 else 'this message type'
                message = (f'{alias}: [TypeNo {kind}] [ClassNum {item[2]}] extension object not appended to {where} '
                           'by its specification')
                extension = {'objects': [{'class_num': item[2]}]}
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    protocol(version).from_fields(type=kind, code=code, body={**body, 'extension': extension})

    def test_in_another_code_a_pointer_is_not_decoded_or_made(self) -> None:
        # RFC 8883 section 3.1 lays it out in a Destination Unreachable of Code 8, Headers too long, alone.
        from pcapkit.protocols.internet.icmp.data import UnknownObject
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        expected = UnknownObject(length=8, class_num=4, c_type=1, data=POINTER[4:])
        for code in (*range(8), 9, 255):
            packet = error(structure(POINTER), code=code)
            message = (f'ICMPv6: [TypeNo 1] [ClassNum 4] extension object not appended to code {code} of this '
                       'message type by its specification')
            for value in VALUES:
                with self.subTest(code=code, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                        rebuilt = ICMPv6.from_data(layer.info)
                        made = construct(layer)
                    self.assertEqual((layer.info.extension.objects, messages), ((expected,), []))
                    self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                        ICMPv6.from_fields(type=1, code=code, body={'data': QUOTED, 'extension': {
                            'objects': [{'class_num': 4, 'pointer': 40}]}})


class CARDSignatureTests(unittest.TestCase):
    """The CARD MN-AR signature option, which RFC 4065 section 3 allocates for IPv4 alone."""

    def test_a_signed_reply_reads_and_rebuilds(self) -> None:
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.protocols.internet.icmp.data import CARDSignatureOption
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        # An AR signs its CARD Reply (RFC 4066 section 6.3); Reserved is kept as read, as a receiver ignores it.
        for reserved in (0, 0xBEEF):
            packet = card(41, REPLY + SIGNATURE[:2] + reserved.to_bytes(2, 'big') + SIGNATURE[4:])
            for value in VALUES:
                with self.subTest(reserved=reserved, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet, 4)
                        rebuilt = ICMPv4.from_data(layer.info)
                        made = construct(layer, 4)
                    option = layer.info.body.options[1]
                    self.assertEqual((option, messages), (CARDSignatureOption(
                        type=137, length=3, reserved=reserved, key_hash=bytes(range(16)), signature=b'sig\x00'), []))
                    self.assertIs(option.type, CARDOptionType.CARD_MN_AR_signature_option)
                    self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_make_pads_the_signature(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        def make(**fields: 'Any') -> bytes:
            return ICMPv4.from_fields(type=41, code=0, checksum=b'\x00\x00', body={'subtype': 0, 'body': {
                'options': [{'type': 137, **fields}]}}).data[8:]

        key = bytes(range(16))
        for case, fields, option in (
                ('padded', {'key_hash': key, 'signature': b'sig'}, SIGNATURE),
                ('no padding', {'key_hash': key, 'signature': b'sigs'}, SIGNATURE[:-1] + b's'),
                ('by default', {}, bytes([137, 3]) + bytes(22)),
                ('a unit more', {'reserved': 1, 'key_hash': key, 'signature': bytes(12)},
                 bytes([137, 4, 0, 1]) + key + bytes(12)),
        ):
            with self.subTest(case=case):
                self.assertEqual(make(**fields).hex(), option.hex())
        with self.assertRaisesRegex(ProtocolError, "^ICMPv4: invalid key hash: must be 16 octets, not b'"):
            make(key_hash=bytes(15))
        with self.assertRaisesRegex(ProtocolError, '^ICMPv4: invalid CARD reserved bits: 65536$'):
            make(reserved=1 << 16)

    def test_a_length_short_of_its_fields_reads_as_not_decoded(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # Its Key Hash ends 20 octets in (RFC 3971 section 5.2).
        for length in (1, 2):
            option = bytes([137, length]) + bytes(8 * length - 2)
            packet = card(41, option)
            message = (f'ICMPv4: [TypeNo 41] [CARD 137] invalid option length: {8 * length} octet(s), short of the '
                       'fields of its type')
            for value in VALUES:
                with self.subTest(length=length, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet, 4)
                    self.assertEqual((layer.info.body.options, messages),
                                     ((UnknownCARDOption(type=137, length=length, data=option[2:]),), [message]))
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                             f'^{re.escape(message)}$'):
                        construct(layer, 4)

    def test_icmpv6_neither_decodes_nor_makes_it(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # Not even one short of the fields of an IPv4 option is warned of; ND option 12 signs the reply (#3810).
        for option in (SIGNATURE, bytes([137, 1]) + bytes(6)):
            packet = card(150, REPLY + option + bytes([12]) + SIGNATURE[1:])
            with self.subTest(length=option[1]):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info)
                    made = construct(layer)
                self.assertEqual((layer.info.body.options[1], messages),
                                 (UnknownCARDOption(type=137, length=option[1], data=option[2:]), []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))
        message = 'ICMPv6: [CARD 137] CARD option type not allocated for this member by its specification'
        for fields in ({'key_hash': bytes(range(16)), 'signature': b'sig'}, {'data': bytes(6)}):
            with self.subTest(fields=sorted(fields)), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                ICMPv6.from_fields(type=150, code=0, body={'subtype': 0, 'body': {'options': [{'type': 137, **fields}]}})


if __name__ == '__main__':
    unittest.main()
