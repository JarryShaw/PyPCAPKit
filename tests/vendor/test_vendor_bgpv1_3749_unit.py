# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.bgpv1` crawlers render the committed modules (#3749).

IANA's BGP registries are BGP-4's, whose codes BGP-1 does not share, so each
crawler reads a ``DATA`` literal transcribed from RFC 1105. Nothing is fetched or
written.

"""
from __future__ import annotations

import importlib
import pathlib
import unittest

from tests.vendor._crawler import render

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Each crawler, by its module, with its class name, the width of its field and the
#: names RFC 1105 gives each code, in sections 3.1 and 3.5.
CRAWLERS = (
    ('message_type', 'MessageType', 8,
     {1: 'OPEN', 2: 'UPDATE', 3: 'NOTIFICATION', 4: 'KEEPALIVE', 5: 'OPEN CONFIRM'}),
    ('opcode', 'Opcode', 16,
     {1: 'link type error in open', 2: 'unknown authentication code', 3: 'authentication failure',
      4: 'update error', 5: 'connection out of sync', 6: 'invalid message length', 7: 'invalid message type',
      8: 'invalid version number', 9: 'invalid AS field in OPEN', 10: 'BGP Cease'}),
    ('update_error', 'UpdateError', 16,
     {1: 'invalid AS count', 2: 'invalid direction code', 3: 'invalid autonomous system',
      4: 'EGP_LINK or INCOMPLETE_LINK link type at other than the end of the AS path list',
      5: 'routing loop', 6: 'invalid gateway field', 7: 'invalid Net Count field', 8: 'invalid network field'}),
)


class BGPv1CrawlerTests(unittest.TestCase):
    """Each crawler against RFC 1105 and its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        for module, name, _, _ in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.bgpv1.{module}'), name)
            with self.subTest(crawler=name):
                self.assertIsNone(getattr(crawler, 'LINK', None))
                committed = ROOT / 'pcapkit' / 'const' / 'bgpv1' / f'{module}.py'
                self.assertEqual(render(crawler), committed.read_text(encoding='utf-8'))

    def test_data_is_the_rfcs(self) -> None:
        """Every other code in range is undefined, so unregistered; one past the field is refused."""
        for module, name, bits, names in CRAWLERS:
            data = importlib.import_module(f'pcapkit.vendor.bgpv1.{module}').DATA
            enum = getattr(importlib.import_module(f'pcapkit.const.bgpv1.{module}'), name)
            with self.subTest(enum=name):
                self.assertEqual({code: entry[0] for code, entry in data.items()}, names)
                self.assertEqual([member.value for member in enum], list(names))
                for undefined in (0, max(names) + 1):
                    self.assertEqual((enum.get(undefined).name, enum.get(undefined)), ('Unassigned', undefined))
                with self.assertRaises(ValueError):
                    enum(1 << bits)

    def test_codes_rfc_1105_assigns_otherwise_than_iana(self) -> None:
        """IANA's BGP-4 Type 5 is ROUTE-REFRESH (RFC 2918), BGP-1's OPEN CONFIRM."""
        from pcapkit.const.bgp.message_type import MessageType as BGP4_MessageType
        from pcapkit.const.bgpv1.message_type import MessageType as BGP1_MessageType

        self.assertEqual((BGP1_MessageType(5).name, BGP4_MessageType(5).name), ('OPEN_CONFIRM', 'ROUTE_REFRESH'))

    def test_exports(self) -> None:
        const = importlib.import_module('pcapkit.const.bgpv1')
        vendor = importlib.import_module('pcapkit.vendor.bgpv1')
        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
