# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.ipv6.srh_tlv` crawler renders the committed module (#2984).

The crawler reads IANA's *Segment Routing Header TLVs* registry, which
:rfc:`8754#section-8.2` creates, through the default CSV pipeline. This suite
hands that pipeline a recorded copy of the registry, so nothing is fetched or
written.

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

#: ``https://www.iana.org/assignments/ipv6-parameters/segment-routing-header-tlvs.csv``,
#: its lines ended ``\r\n`` as the registry serves them.
FIXTURE_CSV = (
    'Value,Description,Reference\r\n'
    '0,Pad1 TLV,[RFC 8754]\r\n'
    '1,Reserved,[RFC 8754]\r\n'
    '2,Reserved,[RFC 8754]\r\n'
    '3,Reserved,[RFC 8754]\r\n'
    '4,PadN TLV,[RFC 8754]\r\n'
    '5,HMAC TLV,[RFC 8754]\r\n'
    '6,Reserved,[RFC 8754]\r\n'
    '7-123,Unassigned,\r\n'
    '124-126,Experimentation and Test,[RFC 8754]\r\n'
    '127,Reserved,[RFC 8754]\r\n'
    '128-251,Unassigned,\r\n'
    '252-254,Experimentation and Test,[RFC 8754]\r\n'
    '255,Reserved,[RFC 8754]\r\n'
)


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class SRHTLVCrawlerTests(unittest.TestCase):
    """The crawler against the registry and the committed module."""

    def test_the_registry_renders_the_committed_module(self) -> None:
        module, = import_from_checkout(self, 'pcapkit.vendor.ipv6.srh_tlv')
        self.assertEqual(module.SRHTLV.LINK,
                         'https://www.iana.org/assignments/ipv6-parameters/segment-routing-header-tlvs.csv')
        vendor, lines = make_crawler(module.SRHTLV, FIXTURE_CSV)
        committed = (ROOT / 'pcapkit' / 'const' / 'ipv6' / 'srh_tlv.py').read_text(encoding='utf-8')
        self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_the_ranges_name_their_codes(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV

        for value, name in ((0, 'Pad1_TLV'), (4, 'PadN_TLV'), (5, 'HMAC_TLV'), (6, 'Reserved_6'),
                            (7, 'Unassigned'), (123, 'Unassigned'), (124, 'Experimentation_and_Test'),
                            (127, 'Reserved_127'), (128, 'Unassigned'), (254, 'Experimentation_and_Test'),
                            (255, 'Reserved_255')):
            with self.subTest(value=value):
                self.assertEqual((SRHTLV(value).name, int(SRHTLV(value))), (name, value))
        for value in (-1, 256):
            with self.subTest(value=value), self.assertRaises(ValueError):
                SRHTLV(value)

    def test_exports(self) -> None:
        import pcapkit.const.ipv6 as const
        import pcapkit.vendor.ipv6 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        self.assertIn('IPv6_SRHTLV', const.__all__)
        self.assertEqual(vendor.IPv6_SRHTLV.__name__, const.IPv6_SRHTLV.__name__)


if __name__ == '__main__':
    unittest.main()
