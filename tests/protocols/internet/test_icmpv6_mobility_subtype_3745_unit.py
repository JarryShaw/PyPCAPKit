# -*- coding: utf-8 -*-
"""ICMPv6 type 150 reads and makes its subtype as ICMPv4 type 41 does. C.f. #3745.

RFC 4065 section 8 gives the Experimental Mobility message of both types one subtype
field and one registry, so each reads the subtype as a ``MobilitySubtype`` member, and
``make()`` takes a member or an int for it (#2593).

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A CARD Request: Type 138, Length 1, Version 1 and the C flag, Sequence Number 1
#: (RFC 4066 section 5.1.2.1).
CARD_REQUEST = bytes.fromhex('8a' '01' '2800' '00000001')


def mobility(kind: int, subtype: int, body: bytes = b'') -> bytes:
    """An Experimental Mobility message of ICMP type ``kind``, code 0 and ``subtype``."""
    return bytes([kind, 0, 0, 0, subtype, 0, 0, 0]) + body


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own, as ICMPv4 or ICMPv6 by its type."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return (ICMPv4 if packet[0] == 41 else ICMPv6)(io.BytesIO(packet), len(packet))


class SubtypeTests(unittest.TestCase):
    """The subtype as type 150 reads it, against type 41, and as ``make()`` takes it."""

    def test_type_150_reads_a_member_as_type_41_does(self) -> None:
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype

        for subtype, body, name in ((0, CARD_REQUEST, 'CARD'), (0xFF, b'', 'Unassigned')):
            with self.subTest(subtype=subtype):
                v4 = parse(mobility(41, subtype, body)).info
                v6 = parse(mobility(150, subtype, body)).info
                for info in (v4, v6):
                    self.assertIsInstance(info.subtype, MobilitySubtype)
                self.assertEqual((int(v6.subtype), v6.subtype.name, type(v6.body)),
                                 (int(v4.subtype), v4.subtype.name, type(v4.body)))
                self.assertEqual((int(v6.subtype), v6.subtype.name), (subtype, name))

    def test_make_takes_a_member_or_an_int(self) -> None:
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        card = {'options': [{'type': 138, 'c': True, 'sequence': 1}]}
        unassigned = mobility(150, 0xFF, b'\x01\x02')
        for given, body, packet in (
                (MobilitySubtype.CARD, {'body': card}, mobility(150, 0, CARD_REQUEST)),
                (0, {'body': card}, mobility(150, 0, CARD_REQUEST)),
                (MobilitySubtype.get(0xFF), {'data': b'\x01\x02'}, unassigned),
                (0xFF, {'data': b'\x01\x02'}, unassigned),
        ):
            with self.subTest(subtype=repr(given)):
                made = ICMPv6.from_fields(type=150, code=0, body={'subtype': given, **body})
                self.assertEqual(made.data.hex(), packet.hex())
                self.assertIsInstance(made.info.subtype, MobilitySubtype)
                self.assertEqual(int(made.info.subtype), int(given))
                info = parse(packet).info
                self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
                rebuilt = ICMPv6.from_fields(type=info.type, code=info.code, checksum=info.checksum,
                                             body=info)
                self.assertEqual(rebuilt.data.hex(), packet.hex())

    def test_a_subtype_past_its_field_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (256, -1):
            with self.subTest(value=value), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv6: invalid subtype: {value!r}")}$'):
                ICMPv6.from_fields(type=150, code=0, body={'subtype': value})


if __name__ == '__main__':
    unittest.main()
