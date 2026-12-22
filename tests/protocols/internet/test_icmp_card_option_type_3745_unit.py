# -*- coding: utf-8 -*-
"""A CARD option of a type without a ``CARDOptionType`` member is read as not decoded. C.f. #3745.

``CARDOptionType`` takes the CARD option types from IANA's rows of RFC 4065, in the
Mobile IP router discovery extensions and the Neighbor Discovery options, and raises
for any other value, though those registries give many to other options: an IPv6
CARD Reply carries the RSA Signature option, Neighbor Discovery option 12 (RFC 4066
section 6.3), which ICMPv6 decodes (#3810). ICMPv4 type 41 and ICMPv6 type 150 each
keep any other such option as its octets, rebuild it as captured, and make it from an
int.

"""
from __future__ import annotations

import io
import itertools
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A CARD Request: Type 138, Length 1, Version 1 and the C flag, Sequence Number 1
#: (RFC 4066 section 5.1.2.1).
CARD_REQUEST = bytes.fromhex('8a' '01' '2800' '00000001')

#: The octets of an option of one 8-octet unit after its type and its length.
DATA = bytes.fromhex('010203040506')


def protocol(kind: int) -> 'Any':
    """ICMPv4 for type 41, ICMPv6 for type 150."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv4 if kind == 41 else ICMPv6


def card(kind: int, options: bytes) -> bytes:
    """A CARD message of ICMP type ``kind``, code 0 and ``options`` (RFC 4066 section 5.1.1)."""
    return bytes([kind, 0, 0, 0, 0, 0, 0, 0]) + options


class UnknownTypeTests(unittest.TestCase):
    """An option of a type without a member, beside a CARD Request, on each ICMP type."""

    def test_it_is_read_as_not_decoded_and_rebuilt(self) -> None:
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption

        # Each value is another option's in one of those registries, as 12 is the RSA Signature option's.
        for kind, value in itertools.product((41, 150), (0, 12, 16, 136, 140, 255)):
            if (kind, value) == (150, 12):
                continue
            with self.subTest(type=kind, value=value):
                packet = card(kind, CARD_REQUEST + bytes([value, 1]) + DATA)
                with collect_protocol_warnings() as messages:
                    info = protocol(kind)(io.BytesIO(packet), len(packet)).info
                request, option = info.body.options
                self.assertIs(request.type, CARDOptionType.CARD_Request_option)
                self.assertEqual(option, UnknownCARDOption(type=value, length=1, data=DATA))
                self.assertNotIsInstance(option.type, CARDOptionType)
                self.assertEqual(option.type.name, '<unassigned>')
                self.assertEqual(messages, [])
                self.assertEqual(protocol(kind).from_data(info).data.hex(), packet.hex())

    def test_make_takes_it_as_an_int(self) -> None:
        # ICMPv6 makes option 12 as the RSA Signature option (#3810).
        for kind, value in ((41, 12), (150, 16)):
            with self.subTest(type=kind):
                for options, packet in (
                        ([{'type': 138, 'c': True, 'sequence': 1}, {'type': value, 'data': DATA}],
                         card(kind, CARD_REQUEST + bytes([value, 1]) + DATA)),
                        # By default, the zeros filling one 8-octet unit.
                        ([{'type': value}], card(kind, bytes([value, 1]) + bytes(6))),
                ):
                    made = protocol(kind).from_fields(type=kind, code=0, checksum=b'\x00\x00',
                                                      body={'subtype': 0, 'body': {'options': options}})
                    self.assertEqual(made.data.hex(), packet.hex())


if __name__ == '__main__':
    unittest.main()
