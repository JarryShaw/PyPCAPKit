# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.icmpv6.fmipv6_message_type` crawler renders the committed module (#3751).

The crawler reads IANA's *FMIPv6 Message Types* registry, which
:rfc:`5568#section-6.1` numbers the Subtype of an ICMPv6 type 154 message from,
through the default CSV pipeline. This suite hands that pipeline a recorded copy of
the registry, so nothing is fetched or written.

"""
from __future__ import annotations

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

#: ``https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-4.csv``,
#: its lines ended ``\r\n`` as the registry serves them.
FIXTURE_CSV = (
    'Subtype,Description,Reference\r\n'
    '0,Reserved,[RFC 5568]\r\n'
    '1,Reserved,[RFC 5568]\r\n'
    '2,RtSolPr,[RFC 5568]\r\n'
    '3,PrRtAdv,[RFC 5568]\r\n'
    '4,HI - Deprecated (Unavailable for Assignment),[RFC 5568]\r\n'
    '5,HAck - Deprecated (Unavailable for Assignment),[RFC 5568]\r\n'
    '6-255,Unassigned,\r\n'
)


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class FMIPv6MessageTypeCrawlerTests(unittest.TestCase):
    """The crawler against the registry and the committed module."""

    def test_the_registry_renders_the_committed_module(self) -> None:
        module, = import_from_checkout(self, 'pcapkit.vendor.icmpv6.fmipv6_message_type')
        self.assertEqual(module.FMIPv6MessageType.LINK,
                         'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-4.csv')
        vendor, lines = make_crawler(module.FMIPv6MessageType, FIXTURE_CSV)
        committed = (ROOT / 'pcapkit' / 'const' / 'icmpv6' / 'fmipv6_message_type.py').read_text(encoding='utf-8')
        self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_the_ranges_name_their_codes(self) -> None:
        from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType

        for value, name in ((0, 'Reserved_0'), (1, 'Reserved_1'), (2, 'RtSolPr'), (3, 'PrRtAdv'),
                            (4, 'HI_Deprecated'), (5, 'HAck_Deprecated'), (6, 'Unassigned'),
                            (255, 'Unassigned')):
            with self.subTest(value=value):
                self.assertEqual((FMIPv6MessageType(value).name, int(FMIPv6MessageType(value))), (name, value))
        for value in (-1, 256):
            with self.subTest(value=value), self.assertRaises(ValueError):
                FMIPv6MessageType(value)

    def test_exports(self) -> None:
        import pcapkit.const.icmpv6 as const
        import pcapkit.vendor.icmpv6 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        self.assertIn('ICMPv6_FMIPv6MessageType', const.__all__)
        self.assertEqual(vendor.ICMPv6_FMIPv6MessageType.__name__, const.ICMPv6_FMIPv6MessageType.__name__)


if __name__ == '__main__':
    unittest.main()
