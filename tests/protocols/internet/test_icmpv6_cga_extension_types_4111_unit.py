# -*- coding: utf-8 -*-
"""#4111: ICMPv6 types each Extension Field of its CGA option with the ``CGAExtension`` registry.

A CGA option's CGA Parameters end in RFC 4581 section 3's Extension Fields, each a 16-bit Type, a
16-bit Data Length and the data. Each Type reads as a member of
``pcapkit.const.mh.cga_extension.CGAExtension``, the registry the Mobility Header's CGA Parameters
option reads it with, and the maker takes the member or an int code, refusing a name and a bool,
as every enumeration field of ``make()`` does (#2593).

"""

from __future__ import annotations

import unittest

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.internet.test_icmpv6_send_certificate_option_3545_unit import construct, first, parse
from tests.protocols.internet.test_icmpv6_send_trust_anchor_and_cga_options_3545_unit import (FIXED, SPKI, cga,
                                                                                              cuts_rebuild_as_captured)

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Multi-Prefix extension of P set and one prefix (RFC 5535 section 5), an experimental
#: one (RFC 4581 section 3) and one of Type 1, which IANA has not assigned.
MULTI_PREFIX = bytes.fromhex('0012' '000c' '80000000' '20010db800000000')
EXPERIMENTAL = bytes.fromhex('fffd' '0002' 'abcd')
UNASSIGNED = bytes.fromhex('0001' '0000')
#: A Router Solicitation holding a CGA option of the three, then a Padding of 3: Length 10.
PACKET = cga(3, FIXED + SPKI + MULTI_PREFIX + EXPERIMENTAL + UNASSIGNED + bytes(3))


def build(types: 'tuple[object, ...]') -> bytes:
    """The octets the maker builds for the three extensions, typed with ``types``."""
    from pcapkit.const.icmpv6.type import Type
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    datas = (MULTI_PREFIX[4:], EXPERIMENTAL[4:], UNASSIGNED[4:])
    fields = {'modifier': FIXED[:16], 'subnet_prefix': FIXED[16:24], 'public_key': SPKI,
              'extensions': [{'type': kind, 'data': data} for kind, data in zip(types, datas)]}
    return ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                              body={'options': [(11, {'parameters': fields})]}).data


class CGAExtensionTypeTests(unittest.TestCase):
    """Each Extension Field's Type against the registry, and back."""

    def test_each_type_is_a_member_of_the_registry(self) -> None:
        from pcapkit.const.mh.cga_extension import CGAExtension

        with collect_protocol_warnings() as messages:
            extensions = first(parse(PACKET)).parameters.extensions
        self.assertEqual(messages, [])
        self.assertEqual([(extension.length, extension.data) for extension in extensions],
                         [(12, MULTI_PREFIX[4:]), (2, EXPERIMENTAL[4:]), (0, b'')])
        for extension in extensions:
            self.assertIsInstance(extension.type, CGAExtension)
        self.assertIs(extensions[0].type, CGAExtension.Multi_Prefix)
        self.assertIs(extensions[1].type, CGAExtension.Exp_FFFD)
        unassigned = CGAExtension.get(1)
        self.assertEqual((int(extensions[2].type), extensions[2].type.name), (1, unassigned.name))

    def test_maker_takes_the_member_or_an_int(self) -> None:
        from pcapkit.const.mh.cga_extension import CGAExtension

        for types in ((CGAExtension.Multi_Prefix, CGAExtension.Exp_FFFD, CGAExtension.get(1)), (0x12, 0xFFFD, 1)):
            with self.subTest(types=types):
                self.assertEqual(build(types).hex(), PACKET.hex())

    def test_maker_refuses_a_name_or_a_bool(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in ('Multi_Prefix', True):
            with self.subTest(kind=kind), self.assertRaisesRegex(ProtocolError, 'invalid extension type'):
                build((kind, 0xFFFD, 1))

    def test_round_trips_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                layer = parse(PACKET)
                rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), ICMPv6.from_data(layer.info.to_dict()).data.hex(),
                                  construct(layer).data.hex()), (PACKET.hex(),) * 3)
                self.assertEqual(rebuilt.info, layer.info)
            self.assertEqual(messages, [])

    def test_cuts_rebuild_as_captured(self) -> None:
        cuts_rebuild_as_captured(self, PACKET)


if __name__ == '__main__':
    unittest.main()
