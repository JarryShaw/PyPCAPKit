# -*- coding: utf-8 -*-
"""The C-Type an ICMP extension object is built with. C.f. #3811.

A construction of an MPLS Label Stack Object (RFC 4950 section 5) replaced the C-Type
it was given with 1, and one of an Interface Identification Object (RFC 8335 section
2.1) refused a C-Type other than 1 to 3; the Interface Information (RFC 5837 section
4.1), Node Identification and Extended Interface Information objects, whose C-Type is
bits of their fields, dropped one given. A C-Type the class decodes now builds from its
fields, any other builds its ``data``, as the reader keeps it, and each reads back as
given; a C-Type the fields contradict, or a field the C-Type does not lay out, is
refused.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An IPv4 header (protocol UDP) and the first eight octets of its payload.
QUOTED = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')


def obj(class_num: int, c_type: int, payload: bytes) -> bytes:
    """An extension object: its length, Class-Num and C-Type, then ``payload`` (RFC 4884 section 8)."""
    return (4 + len(payload)).to_bytes(2, 'big') + bytes([class_num, c_type]) + payload


def message(item: 'Any') -> 'tuple[Any, bytes]':
    """``item`` built in a message its specification appends it to, with zero checksums; and that message."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    extension = {'checksum': b'\x00\x00', 'objects': [item]}
    if item['class_num'] == 3:  # RFC 8335 section 2: an Extended Echo Request
        made = ICMPv4.from_fields(type=42, code=0, checksum=b'\x00\x00', body={
            'id': 0x1234, 'seq': 1, 'local': True, 'extension': extension})
        return made, bytes([42, 0, 0, 0, 0x12, 0x34, 1, 1, 0x20, 0, 0, 0])
    if item['class_num'] == 4:  # RFC 8883 section 3.1: an ICMPv6 Destination Unreachable of Code 8
        quoted = bytes.fromhex('6000000000081140') + bytes(15) + b'\x01' + bytes(15) + b'\x02' + QUOTED[20:]
        made = ICMPv6.from_fields(type=1, code=8, checksum=b'\x00\x00', body={'data': quoted, 'extension': extension})
        return made, bytes([1, 8, 0, 0, 16, 0, 0, 0]) + quoted + bytes(80) + bytes([0x20, 0, 0, 0])
    made = ICMPv4.from_fields(type=11, code=0, checksum=b'\x00\x00', body={'data': QUOTED, 'extension': extension})
    return made, bytes([11, 0, 0, 0, 0, 32, 0, 0]) + QUOTED + bytes(100) + bytes([0x20, 0, 0, 0])


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own, as ICMPv6 for its type 1."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return (ICMPv6 if packet[0] == 1 else ICMPv4)(io.BytesIO(packet), len(packet))


class ObjectCTypeTests(unittest.TestCase):
    """Each class builds the C-Type it is given, and reads it back."""

    def test_each_class_reads_back_the_c_type_given(self) -> None:
        from pcapkit.protocols.internet.icmp import data

        for item, payload, kind in (
                ({'class_num': 1, 'c_type': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]},
                 bytes.fromhex('00010101'), data.MPLSLabelStackObject),
                # RFC 4950 section 7: IANA leaves every other C-Type reserved, available or private.
                ({'class_num': 1, 'c_type': 0}, b'', data.UnknownObject),
                ({'class_num': 1, 'c_type': 9, 'data': bytes(4)}, bytes(4), data.UnknownObject),
                ({'class_num': 1, 'c_type': 0xFF, 'data': b'abcdefgh'}, b'abcdefgh', data.UnknownObject),
                ({'class_num': 2, 'c_type': 0xC8, 'role': 3, 'if_index': 7}, (7).to_bytes(4, 'big'),
                 data.InterfaceInformationObject),
                ({'class_num': 3, 'c_type': 2, 'if_index': 7}, (7).to_bytes(4, 'big'),
                 data.InterfaceIdentificationByIndex),
                # RFC 8335 section 2.1 lays out C-Types 1 to 3 alone.
                ({'class_num': 3, 'c_type': 0, 'data': b'abcd'}, b'abcd', data.UnknownObject),
                ({'class_num': 3, 'c_type': 4}, b'', data.UnknownObject),
                ({'class_num': 3, 'c_type': 0xFF, 'data': bytearray(8)}, bytes(8), data.UnknownObject),
                ({'class_num': 4, 'c_type': 1, 'pointer': 40}, (40).to_bytes(4, 'big'),
                 data.ExtendedInformationObject),
                ({'class_num': 5, 'c_type': 0x09, 'reserved': 1, 'reserved_2': 1}, b'', data.NodeIdentificationObject),
                ({'class_num': 7, 'c_type': 0x28, 'role': 2, 'if_index': 7}, (7).to_bytes(4, 'big'),
                 data.ExtendedInterfaceInformationObject),
        ):
            with self.subTest(item=item):
                with collect_protocol_warnings() as messages:
                    made, head = message(item)
                    parsed = parse(made.data)
                    rebuilt = type(parsed).from_data(parsed.info).data
                objects = parsed.info.extension.objects
                packet = head + obj(item['class_num'], item['c_type'], payload)
                self.assertEqual((made.data.hex(), rebuilt.hex(), messages), (packet.hex(), packet.hex(), []))
                self.assertEqual((type(objects[0]), objects[0].class_num, objects[0].c_type),
                                 (kind, item['class_num'], item['c_type']))
                if kind is data.UnknownObject:
                    self.assertEqual(objects[0].data, payload)

    def test_a_construction_refuses_a_c_type_or_field_it_cannot_read_back(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        mpls = '[ClassNum 1] invalid MPLS Label Stack Object'
        ident = '[ClassNum 3] invalid Interface Identification Object'
        for item, refused in (
                ({'class_num': 1, 'c_type': 9, 'entries': [{'label': 16}]},
                 f'{mpls}: entries for C-Type 9, which lays out none'),
                # The data would read back as more entries, or the object as not decoded.
                ({'class_num': 1, 'data': bytes(4)}, f'{mpls}: data for C-Type 1, which lays out entries alone'),
                ({'class_num': 1, 'c_type': 256}, 'invalid c_type: 256'),
                ({'class_num': 3, 'c_type': 4, 'name': 'eth0'},
                 f'{ident}: name given, which C-Type 4 does not lay out'),
                ({'class_num': 3, 'name': 'eth0', 'afi': 1}, f'{ident}: afi given, which C-Type 1 does not lay out'),
                ({'class_num': 3, 'name': 'eth0', 'address': '10.0.0.1'},
                 f'{ident}: address given, which C-Type 1 does not lay out'),
                ({'class_num': 3, 'if_index': 7, 'reserved': 1, 'data': b'abcd'},
                 f'{ident}: reserved, data given, which C-Type 2 does not lay out'),
                ({'class_num': 3, 'c_type': 256}, 'invalid c_type: 256'),
                # Their C-Type is the bits of their fields.
                ({'class_num': 2, 'c_type': 0xC0}, '[ClassNum 2] invalid C-Type: 0xc0, not the 0x00 its fields give'),
                ({'class_num': 2, 'c_type': 0x08}, '[ClassNum 2] invalid C-Type: 0x08, not the 0x00 its fields give'),
                ({'class_num': 5, 'c_type': 0x04}, '[ClassNum 5] invalid C-Type: 0x04, not the 0x00 its fields give'),
                ({'class_num': 7, 'c_type': 0x30, 'mtu': 1500},
                 '[ClassNum 7] invalid C-Type: 0x30, not the 0x01 its fields give'),
                ({'class_num': 7, 'c_type': 256}, 'invalid c_type: 256'),
                ({'class_num': 2, 'c_type': 0x80, 'role': 2, 'if_index': 7},
                 '[ClassNum 2] invalid C-Type: 0x80, not the 0x88 its fields give'),
        ):
            with self.subTest(item=item), collect_protocol_warnings(), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv4: {refused}")}$'):
                message(item)

    def test_a_data_model_is_checked_as_a_mapping_is(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for model, refused in (
                (data.InterfaceInformationObject(length=8, class_num=2, c_type=0x00, role=0, reserved_1=0, reserved_2=0,
                                                 if_index=7, address=None, name=None, mtu=None, data=b''),
                 '[ClassNum 2] invalid C-Type: 0x00, not the 0x08 its fields give'),
                (data.MPLSLabelStackObject(length=8, class_num=1, c_type=2,
                                           entries=(data.LabelStackEntry(label=16, exp=0, s=True, ttl=1),)),
                 '[ClassNum 1] invalid MPLS Label Stack Object: entries for C-Type 2, which lays out none'),
        ):
            with self.subTest(model=model), collect_protocol_warnings(), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv4: {refused}")}$'):
                ICMPv4.from_fields(type=11, code=0, body={'data': QUOTED, 'extension': {'objects': [model]}})


if __name__ == '__main__':
    unittest.main()
