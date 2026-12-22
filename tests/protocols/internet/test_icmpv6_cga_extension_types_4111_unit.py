# -*- coding: utf-8 -*-
"""#4111: ICMPv6 reads the Extension Fields of its CGA option as the Mobility Header reads them.

A CGA option's CGA Parameters end in RFC 4581 section 3's Extension Fields, each a 16-bit Type, a
16-bit Data Length and the data. ICMPv6 reads them with ``pcapkit.corekit.cga.reader``, the
reader the Mobility Header's CGA Parameters option shares: each Type a member of
``pcapkit.const.mh.cga_extension.CGAExtension``, and a Multi-Prefix extension (RFC 5535 section
5) read into its P flag, reserved bits and prefixes. The maker takes the member or an int code,
refusing a name and a bool, as every enumeration field of ``make()`` does (#2593), and builds a
Multi-Prefix extension from those fields. A key that no field of the CGA Parameters, or of the
extension, names is refused, not dropped (#3572).

An Ext Len leaving part of a prefix keeps the CGA Parameters as captured, and one short of the
extension's fields is read from them, each warned of, refused on a construction, and silent
under ``wireshark``, as tshark 5.0.1 reads every Extension Field as Type, Length and Data.

"""

from __future__ import annotations

import unittest

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.internet.test_icmpv6_send_certificate_option_3545_unit import (construct,
                                                                                    first, parse)
from tests.protocols.internet.test_icmpv6_send_trust_anchor_and_cga_options_3545_unit import (
    FIXED, SPKI, cga, cuts_rebuild_as_captured)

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
#: A Multi-Prefix extension whose Ext Len of 5 leaves seven octets of its prefix out.
PART_PREFIX = bytes.fromhex('0012' '0005' '80000000' 'ff')
#: A Multi-Prefix extension whose Ext Len of 2 is short of its 4-octet flags, then an experimental one.
SHORT_FLAGS = bytes.fromhex('0012' '0002' 'abcd') + EXPERIMENTAL
#: The warning the first is read with, led by ICMPv6's alias rather than the Mobility Header's.
PART_PREFIX_WARNING = 'ICMPv6: [CGA Ext 18] invalid length: 5, not a whole number of 8-octet items'
#: The warning the second is read with, as the Mobility Header reads it (#3259).
SHORT_FLAGS_WARNING = ('Field extensions has an option whose Length disagrees with its fields: '
                       '<CGAExtension.Multi_Prefix: 18> at offset 0 of 12 declares 6 octet(s), fewer than its '
                       'fields take')


def padded(extensions: bytes) -> bytes:
    """A Router Solicitation holding a CGA option of ``extensions``, padded to 8 octets."""
    pad = -(4 + len(FIXED + SPKI + extensions)) % 8
    return cga(pad, FIXED + SPKI + extensions + bytes(pad))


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
        from pcapkit.corekit.cga import data

        with collect_protocol_warnings() as messages:
            extensions = first(parse(PACKET)).parameters.extensions
        self.assertEqual(messages, [])
        self.assertEqual([type(extension) for extension in extensions],
                         [data.MultiPrefixExtension, data.ExperimentalExtension, data.UnknownExtension])
        self.assertEqual([extension.length for extension in extensions], [16, 6, 4])
        self.assertEqual([extensions[1].data, extensions[2].data], [EXPERIMENTAL[4:], b''])
        for extension in extensions:
            self.assertIsInstance(extension.type, CGAExtension)
        self.assertIs(extensions[0].type, CGAExtension.Multi_Prefix)
        self.assertIs(extensions[1].type, CGAExtension.Exp_FFFD)
        unassigned = CGAExtension.get(1)
        self.assertEqual((int(extensions[2].type), extensions[2].type.name), (1, unassigned.name))

    def test_multi_prefix_is_read_into_its_prefixes(self) -> None:
        from pcapkit.corekit.cga.data import MultiPrefixExtension

        extension = first(parse(PACKET)).parameters.extensions[0]
        self.assertEqual(extension, MultiPrefixExtension(type=0x12, length=16, flag=True, reserved=0,
                                                         prefixes=(0x20010DB800000000,)))

    def test_maker_builds_a_multi_prefix_from_its_fields(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for code in (CGAExtension.Multi_Prefix, 0x12):
            fields = {'modifier': FIXED[:16], 'subnet_prefix': FIXED[16:24], 'public_key': SPKI,
                      'extensions': [{'type': code, 'flag': True, 'prefixes': [0x20010DB800000000]},
                                     {'type': 0xFFFD, 'data': EXPERIMENTAL[4:]}, {'type': 1}]}
            with self.subTest(code=code):
                built = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                           body={'options': [(11, {'parameters': fields})]}).data
                self.assertEqual(built.hex(), PACKET.hex())

    def test_maker_refuses_a_field_past_its_size(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        layer = ICMPv6.__new__(ICMPv6)
        for extension, message in (({'type': 0x12, 'reserved': 1 << 31}, 'invalid extension reserved'),
                                   ({'type': 0x12, 'prefixes': [1 << 64]}, 'invalid extension prefix'),
                                   ({'type': 0x12, 'data': 'ab'}, r'\[OptNo 11\] invalid extension: '),
                                   ((0x12, b''), r'\[OptNo 11\] invalid extension: ')):
            with self.subTest(extension=extension), self.assertRaisesRegex(ProtocolError, message):
                layer._make_cga_extension(11, extension)  # pylint: disable=protected-access

    def test_maker_refuses_a_key_the_parameters_do_not_take(self) -> None:
        """A misspelt field of the CGA Parameters is refused, not dropped (#3572)."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for fields, key in (({'modifer': FIXED[:16], 'public_key': SPKI}, "'modifer' (did you mean 'modifier'?)"),
                            ({'public_key': SPKI, 'extension': [{'type': 1, 'data': b'ab'}]},
                             "'extension' (did you mean 'extensions'?)")):
            with self.subTest(fields=fields):
                with self.assertRaises(UnexpectedKeyword) as context:
                    ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                       body={'options': [(11, {'parameters': fields})]})
                self.assertEqual(str(context.exception),
                                 f'ICMPv6: [OptNo 11] [parameters] unexpected keyword(s): {key}')

    def test_maker_refuses_a_key_the_extension_does_not_take(self) -> None:
        """A misspelt field, or a Multi-Prefix extension's fields beside ``data``, is refused, not dropped (#3572)."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for extension, code, key in (({'type': 0x12, 'prefix': [1]}, 18, "'prefix' (did you mean 'prefixes'?)"),
                                     ({'type': 0x12, 'data': b'', 'flag': True}, 18, "'flag'"),
                                     ({'type': 1, 'flag': True}, 1, "'flag'"),
                                     ({'type': 0xFFFD, 'dat': b''}, 0xFFFD, "'dat' (did you mean 'data'?)")):
            fields = {'modifier': FIXED[:16], 'subnet_prefix': FIXED[16:24], 'public_key': SPKI,
                      'extensions': [extension]}
            with self.subTest(extension=extension):
                with self.assertRaises(UnexpectedKeyword) as context:
                    ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                       body={'options': [(11, {'parameters': fields})]})
                self.assertEqual(str(context.exception),
                                 f'ICMPv6: [OptNo 11] [CGA Ext {code}] unexpected keyword(s): {key}')

    def test_an_ext_len_leaving_part_of_a_prefix_keeps_the_parameters_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        packet = padded(PART_PREFIX)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    self.assertEqual(first(layer).parameters, FIXED + SPKI + PART_PREFIX)
                    self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet.hex())
                self.assertEqual(messages, [] if value == 'wireshark' else [PART_PREFIX_WARNING] * 2)
                if value == 'wireshark':
                    self.assertEqual(construct(layer).data.hex(), packet.hex())
                    continue
                with self.assertRaisesRegex(ProtocolError, r'invalid length: 5, not a whole number'):
                    construct(layer)

    def test_an_ext_len_short_of_the_fields_is_read_from_them(self) -> None:
        from pcapkit.corekit.cga.data import ExperimentalExtension, MultiPrefixExtension
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        packet = padded(SHORT_FLAGS)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    prefix, experimental = first(layer).parameters.extensions
                    self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet.hex())
                    self.assertEqual(ICMPv6.from_data(layer.info.to_dict()).data.hex(), packet.hex())
                self.assertEqual(messages, [] if value == 'wireshark' else [SHORT_FLAGS_WARNING] * 3)
                self.assertIsInstance(prefix, MultiPrefixExtension)
                self.assertEqual(prefix['__declared__'], SHORT_FLAGS[:6])
                self.assertEqual(experimental, ExperimentalExtension(type=0xFFFD, length=6, data=b'\xab\xcd'))
                if value == 'wireshark':
                    self.assertEqual(construct(layer).data.hex(), packet.hex())
                    continue
                with self.assertRaisesRegex(ProtocolError, 'disagrees with its fields'):
                    construct(layer)

    def test_the_shared_reader_leads_its_refusal_with_the_alias_given(self) -> None:
        from pcapkit.corekit.cga.reader import read_extension_fields
        from pcapkit.utilities.exceptions import ProtocolError

        for alias in ('ICMPv6', 'MH'):
            with self.subTest(alias=alias), self.assertRaisesRegex(ProtocolError, rf'^{alias}: \[CGA Ext 18\] '):
                read_extension_fields(PART_PREFIX, alias)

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
