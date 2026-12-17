# -*- coding: utf-8 -*-
"""The ICMPv6 Node Information and 6LoWPAN registry crawlers render the committed modules (#3753).

:mod:`pcapkit.vendor.icmpv6.qtype` reads IANA's Qtypes (:rfc:`4620#section-7`),
:mod:`pcapkit.vendor.icmpv6.aro_status` its Address Registration Option Status
Values (:rfc:`6775#section-12`, reduced to 64 values by :rfc:`9010#section-8`),
the two Code Suffix crawlers its Type 157 and Type 158 Code Suffix registries
(:rfc:`8505#section-9.3`), and :mod:`pcapkit.vendor.icmpv6.p_field` its P-Field
Values (:rfc:`9685#section-14.1`), each through the default CSV pipeline, which
the Qtype crawler carries past IANA's listing to the field's 16 bits
(:rfc:`4620#section-4`). This suite hands that pipeline recorded copies of the
registries, so nothing is fetched or written.

"""
from __future__ import annotations

import importlib
import importlib.util
import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs, as
#: :mod:`tests.vendor.test_ipx_packet_unit` checks them.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: Module -> (class, the registry's CSV as IANA serves it, lines ended ``\r\n``,
#: and value -> member name, the out-of-range values after).
REGISTRIES = {
    'qtype': ('Qtype', 'icmpv6-parameters-10.csv', (
        'Value,Description,Reference',
        '0,NOOP,[RFC 4620]',
        '1,Unused,[RFC 4620]',
        '2,Node Name,[RFC 4620]',
        '3,Node Addresses,[RFC 4620]',
        '4,IPv4 Addresses,[RFC 4620]',
        '5-255,Unassigned,',
    ), {0: 'NOOP', 1: 'Unused', 2: 'Node_Name', 3: 'Node_Addresses', 4: 'IPv4_Addresses', 5: 'Unassigned',
        255: 'Unassigned'}, (-1, 65536)),
    'aro_status': ('AROStatus', 'address-registration.csv', (
        'Value,Description,Reference',
        '0,Success,[RFC 6775]',
        '1,Duplicate Address,[RFC 6775]',
        '2,Neighbor Cache Full,[RFC 6775]',
        '3,Moved,[RFC 8505]',
        '4,Removed,[RFC 8505]',
        '5,Validation Requested,[RFC 8505]',
        '6,Duplicate Source Address,[RFC 8505]',
        '7,Invalid Source Address,[RFC 8505]',
        '8,Registered Address Topologically Incorrect,[RFC 8505]',
        '9,6LBR Registry Saturated,[RFC 8505]',
        '10,Validation Failed,[RFC 8505]',
        '11,Registration Refresh Request,[RFC 9685]',
        '12,Invalid Registration,[RFC 9685]',
        '13-63,Unassigned,[RFC 9010]',
    ), {0: 'Success', 9: 'AROStatus_6LBR_Registry_Saturated', 12: 'Invalid_Registration', 13: 'Unassigned',
        63: 'Unassigned'}, (-1, 64)),
    'duplicate_address_request_code_suffix': (
        'DuplicateAddressRequestCodeSuffix', 'icmpv6-parameters-codes-type-157-code-suffix.csv', (
            'Code Suffix,Meaning,Reference',
            '0,DAR message,[RFC 6775]',
            '1,EDAR message with 64-bit ROVR field,[RFC 8505]',
            '2,EDAR message with 128-bit ROVR field,[RFC 8505]',
            '3,EDAR message with 192-bit ROVR field,[RFC 8505]',
            '4,EDAR message with 256-bit ROVR field,[RFC 8505]',
            '5-15,Unassigned,',
        ), {0: 'DAR_message', 1: 'EDAR_message_with_64_bit_ROVR_field', 4: 'EDAR_message_with_256_bit_ROVR_field',
            5: 'Unassigned', 15: 'Unassigned'}, (-1, 16)),
    'duplicate_address_confirmation_code_suffix': (
        'DuplicateAddressConfirmationCodeSuffix', 'icmpv6-parameters-codes-type-158-code-suffix.csv', (
            'Code Suffix,Meaning,Reference',
            '0,DAC message,[RFC 6775]',
            '1,EDAC message with 64-bit ROVR field,[RFC 8505]',
            '2,EDAC message with 128-bit ROVR field,[RFC 8505]',
            '3,EDAC message with 192-bit ROVR field,[RFC 8505]',
            '4,EDAC message with 256-bit ROVR field,[RFC 8505]',
            '5-15,Unassigned,',
        ), {0: 'DAC_message', 2: 'EDAC_message_with_128_bit_ROVR_field', 4: 'EDAC_message_with_256_bit_ROVR_field',
            5: 'Unassigned', 15: 'Unassigned'}, (-1, 16)),
    # Every value of the two-bit field is a member, so none resolves as unassigned.
    'p_field': ('PField', 'p-field-values.csv', (
        'Value,Registered Address Type Indicator,Reference',
        '0,Registration for a Unicast Address,[RFC 9685]',
        '1,Registration for a Multicast Address,[RFC 9685]',
        '2,Registration for an Anycast Address,[RFC 9685]',
        '3,Registration for a Unicast Prefix,[RFC 9926]',
    ), {0: 'Registration_for_a_Unicast_Address', 1: 'Registration_for_a_Multicast_Address',
        2: 'Registration_for_an_Anycast_Address', 3: 'Registration_for_a_Unicast_Prefix'}, (-1, 4)),
}


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class ICMPv6RegistryCrawlerTests(unittest.TestCase):
    """Each crawler against its registry and the committed module."""

    def test_each_registry_renders_the_committed_module(self) -> None:
        for name, (klass, csv, rows, _, _) in REGISTRIES.items():
            with self.subTest(module=name):
                module, = import_from_checkout(self, f'pcapkit.vendor.icmpv6.{name}')
                crawler = getattr(module, klass)
                self.assertEqual(crawler.LINK, f'https://www.iana.org/assignments/icmpv6-parameters/{csv}')
                vendor, lines = make_crawler(crawler, ''.join(f'{row}\r\n' for row in rows))
                committed = (ROOT / 'pcapkit' / 'const' / 'icmpv6' / f'{name}.py').read_text(encoding='utf-8')
                self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_the_ranges_name_their_values(self) -> None:
        for name, (klass, _, _, members, outside) in REGISTRIES.items():
            registry = getattr(importlib.import_module(f'pcapkit.const.icmpv6.{name}'), klass)
            for value, member in members.items():
                with self.subTest(module=name, value=value):
                    self.assertEqual((registry(value).name, int(registry(value))), (member, value))
            for value in outside:
                with self.subTest(module=name, value=value), self.assertRaises(ValueError):
                    registry(value)

    def test_qtype_takes_its_fields_sixteen_bits(self) -> None:
        """IANA lists Qtypes up to 255 only, but the rest of the 16-bit field resolves as ``Unassigned`` too."""
        from pcapkit.const.icmpv6.qtype import Qtype
        from pcapkit.utilities.exceptions import EnumValueError

        for value in (256, 300, 65535):
            for lookup in (Qtype, Qtype.get):
                with self.subTest(value=value, lookup=lookup.__name__):
                    member = lookup(value)
                    self.assertEqual((member.name, int(member)), ('Unassigned', value))
                    self.assertNotIn(value, Qtype._value2member_map_)
        for value in (-1, 65536):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    Qtype(value)
                with self.assertRaises(EnumValueError):
                    Qtype.get(value)

    def test_exports(self) -> None:
        import pcapkit.const.icmpv6 as const
        import pcapkit.vendor.icmpv6 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name, (klass, *_) in REGISTRIES.items():
            with self.subTest(module=name):
                self.assertIs(getattr(const, f'ICMPv6_{klass}'),
                              getattr(importlib.import_module(f'pcapkit.const.icmpv6.{name}'), klass))
                self.assertEqual(getattr(vendor, f'ICMPv6_{klass}').__name__, klass)


if __name__ == '__main__':
    unittest.main()
