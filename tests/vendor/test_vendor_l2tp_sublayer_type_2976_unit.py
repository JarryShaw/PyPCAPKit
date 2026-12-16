# -*- coding: utf-8 -*-
"""The L2-Specific Sublayer Type crawler renders the committed module (#2976).

The registry is IANA's ``l2tp-parameters-37.csv`` (RFC 3931, section 10.9), fed
here as rows in the shape its CSV export gives them, the DOCSIS references
wrapped over indented lines. Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The DOCSIS reference IANA gives types 3 and 4, wrapped as its export wraps it.
DOCSIS = ('"[""Data-Over-Cable\n        Service Interface Specifications: Downstream External PHY '
          'Interface\n        Specification CM-SP-DEPI-I01-050805"", DOCSIS, August 2005]"')

#: IANA's ``l2tp-parameters-37.csv``, split at its CRLF record separators as
#: :meth:`Vendor.request <pcapkit.vendor.default.Vendor.request>` splits it.
ROWS = [
    'Value,Description,Reference,Registration Date',
    '0,No L2-Specific Sublayer,[RFC 3931],',
    '1,Default L2-Specific Sublayer present,[RFC 3931],',
    '2,ATM-Specific Sublayer present,[RFC 4454],',
    f'3,MPT-Specific Sublayer,{DOCSIS},2006-01-30',
    f'4,PSP-Specific Sublayer,{DOCSIS},2006-01-30',
]


def _render(data: 'list[str]') -> 'str':
    """The module the crawler writes from ``data``, with no fetch and no write."""
    from pcapkit.vendor.l2tp.sublayer_type import SublayerType

    self = object.__new__(SublayerType)
    self.NAME = SublayerType.__name__
    self.DOCS = SublayerType.__doc__
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


class SublayerTypeCrawlerTests(unittest.TestCase):
    """The crawler against its committed module."""

    def test_crawler_reproduces_its_module(self) -> None:
        committed = (ROOT / 'pcapkit' / 'const' / 'l2tp' / 'sublayer_type.py').read_text(encoding='utf-8')
        self.assertEqual(_render(ROWS), committed)

    def test_wrapped_references_are_collapsed(self) -> None:
        text = _render(ROWS)
        self.assertIn('#: MPT-Specific Sublayer ["Data-Over-Cable Service Interface Specifications:', text)
        self.assertNotIn('Data-Over-Cable  ', text)

    def test_unlisted_values_are_unassigned(self) -> None:
        from pcapkit.const.l2tp.sublayer_type import SublayerType

        self.assertIn("return cls._unregistered_member(value, 'Unassigned')", _render(ROWS))
        for value in (5, 0xFFFF):
            with self.subTest(value=value):
                self.assertEqual(SublayerType.get(value).name, 'Unassigned')
                self.assertEqual(int(SublayerType.get(value)), value)
        for value in (-1, 0x10000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                SublayerType.get(value)

    def test_link(self) -> None:
        from pcapkit.vendor.l2tp.sublayer_type import SublayerType

        self.assertEqual(SublayerType.LINK,
                         'https://www.iana.org/assignments/l2tp-parameters/l2tp-parameters-37.csv')

    def test_exports(self) -> None:
        import pcapkit.const.l2tp as const
        import pcapkit.vendor.l2tp as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
