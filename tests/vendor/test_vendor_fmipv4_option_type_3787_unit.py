# -*- coding: utf-8 -*-
"""The FMIPv4 option type and address code crawlers render the committed modules (#3787).

The option types of RFC 4988 section 6 are its rows in IANA's Mobile IP extensions of
ICMP Router Discovery messages (section 8). The fixture is that CSV, whole, fed
through the crawler's own ``request``, ``count`` and ``context``. IANA keeps no
registry of the Option-Codes of section 6.2, so their crawler reads a ``DATA`` literal.
Nothing is fetched or written.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize, render
from tests.vendor.test_vendor_icmp_extension_3745_unit import MOBILE_IP_EXTENSION

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'


class FMIPv4OptionTypeCrawlerTests(unittest.TestCase):
    """The crawler against its committed module, and what it keeps of its rows."""

    def test_the_rows_of_rfc_4988_reproduce_the_module(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.icmp.fmipv4_option_type')
        vendor, data = make_crawler(crawler.FMIPv4OptionType, MOBILE_IP_EXTENSION)
        committed = ROOT / 'pcapkit' / 'const' / 'icmp' / 'fmipv4_option_type.py'
        self.assertEqual(normalize(vendor.context(data)), committed.read_text(encoding='utf-8'))
        self.assertEqual(crawler.FMIPv4OptionType.LINK,
                         'https://www.iana.org/assignments/mobileip-numbers/mobileip-numbers-3.csv')

    def test_a_value_without_an_fmipv4_row_raises(self) -> None:
        """A value the registry gives another extension, or none, is no FMIPv4 option type."""
        from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType

        self.assertEqual({int(member): name for name, member in FMIPv4OptionType.__members__.items()}, {
            20: 'Link_Layer_Address_Option_Format', 21: 'New_IPv4_Address', 22: 'New_Router_Prefix_Information',
        })
        # Mobile IPv4's 0 and 19 are other extensions, 23 is unassigned, and 137 is CARD's.
        for value in (0, 19, 23, 137, 0x100):
            with self.subTest(value=value), self.assertRaises(ValueError):
                FMIPv4OptionType.get(value)

    def test_a_call_of_a_value_in_no_row_raises(self) -> None:
        """A value in no row, or past the octet, raises through ``_missing_``, as for CARD and CXTP."""
        from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType

        for value in (99, 0x100):
            with self.subTest(value=value), self.assertRaises(ValueError):
                FMIPv4OptionType(value)

    def test_exports(self) -> None:
        import pcapkit.const.icmp as const
        import pcapkit.vendor.icmp as vendor

        self.assertEqual(const.ICMP_FMIPv4OptionType.__module__, 'pcapkit.const.icmp.fmipv4_option_type')
        self.assertEqual(vendor.ICMP_FMIPv4OptionType.__module__, 'pcapkit.vendor.icmp.fmipv4_option_type')


class FMIPv4AddressCodeCrawlerTests(unittest.TestCase):
    """The crawler of the New IPv4 Address Option-Codes against its committed module."""

    def test_the_data_reproduces_the_module(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.icmp.fmipv4_address_code')
        committed = ROOT / 'pcapkit' / 'const' / 'icmp' / 'fmipv4_address_code.py'
        self.assertEqual(render(crawler.FMIPv4AddressCode), committed.read_text(encoding='utf-8'))

    def test_the_data_is_the_rfc(self) -> None:
        """RFC 4988, section 6.2."""
        from pcapkit.vendor.icmp.fmipv4_address_code import DATA

        self.assertEqual({code: name for code, (name, _) in DATA.items()},
                         {1: 'Previous_CoA', 2: 'New_CoA', 3: 'NAR_IP_Address'})

    def test_a_value_without_a_code_is_unassigned(self) -> None:
        """A value the RFC gives no address resolves unminted, and one past the octet raises."""
        from pcapkit.const.icmp.fmipv4_address_code import FMIPv4AddressCode

        for value in (0, 4, 0xFF):
            with self.subTest(value=value):
                member = FMIPv4AddressCode.get(value)
                self.assertEqual((int(member), member.name), (value, 'Unassigned'))
        self.assertEqual([int(member) for member in FMIPv4AddressCode], [1, 2, 3])
        with self.assertRaises(ValueError):
            FMIPv4AddressCode(0x100)

    def test_exports(self) -> None:
        import pcapkit.const.icmp as const
        import pcapkit.vendor.icmp as vendor

        self.assertEqual(const.ICMP_FMIPv4AddressCode.__module__, 'pcapkit.const.icmp.fmipv4_address_code')
        self.assertEqual(vendor.ICMP_FMIPv4AddressCode.__module__, 'pcapkit.vendor.icmp.fmipv4_address_code')


if __name__ == '__main__':
    unittest.main()
