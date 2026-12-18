# -*- coding: utf-8 -*-
"""The FMIPv4 option type crawler renders the committed module (#3787).

The option types of RFC 4988 section 6 are its rows in IANA's Mobile IP extensions of
ICMP Router Discovery messages (section 8). The fixture is that CSV, whole, fed
through the crawler's own ``request``, ``count`` and ``context``. Nothing is fetched or
written.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize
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


if __name__ == '__main__':
    unittest.main()
