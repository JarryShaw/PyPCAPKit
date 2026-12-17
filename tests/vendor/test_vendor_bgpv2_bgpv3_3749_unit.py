# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.bgpv2` and :mod:`pcapkit.vendor.bgpv3` crawlers render the committed modules (#3749).

IANA's BGP registries are BGP-4's, whose codes BGP-2 and BGP-3 do not share, so
each crawler reads a ``DATA`` literal transcribed from RFC 1163 and RFC 1267.
Nothing is fetched or written.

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

#: Each crawler, by its package and module, with its class name and the names its
#: RFC gives each code: RFC 1163, sections 4.1, 4.5 and 5, and RFC 1267, section 4.5.
CRAWLERS = (
    ('bgpv2', 'message_type', 'MessageType', {1: 'OPEN', 2: 'UPDATE', 3: 'NOTIFICATION', 4: 'KEEPALIVE'}),
    ('bgpv2', 'path_attribute', 'PathAttribute',
     {1: 'ORIGIN', 2: 'AS_PATH', 3: 'NEXT_HOP', 4: 'UNREACHABLE', 5: 'INTER-AS METRIC'}),
    ('bgpv2', 'error_code', 'ErrorCode',
     {1: 'Message Header Error', 2: 'OPEN Message Error', 3: 'UPDATE Message Error', 4: 'Hold Timer Expired',
      5: 'Finite State Machine Error', 6: 'Cease'}),
    ('bgpv2', 'open_message_error', 'OpenMessageError',
     {0: 'Unspecific', 1: 'Unsupported Version Number', 2: 'Bad Peer AS', 3: 'Unsupported Authentication Code',
      4: 'Authentication Failure'}),
    ('bgpv2', 'update_message_error', 'UpdateMessageError',
     {0: 'Unspecific', 1: 'Malformed Attribute List', 2: 'Unrecognized Well-known Attribute',
      3: 'Missing Well-known Attribute', 4: 'Attribute Flags Error', 5: 'Attribute Length Error',
      6: 'Invalid ORIGIN Attribute', 7: 'AS Routing Loop', 8: 'Invalid NEXT_HOP Attribute',
      9: 'Optional Attribute Error', 10: 'Invalid Network Field'}),
    ('bgpv3', 'open_message_error', 'OpenMessageError',
     {0: 'Unspecific', 1: 'Unsupported Version Number', 2: 'Bad Peer AS', 3: 'Bad BGP Identifier',
      4: 'Unsupported Authentication Code', 5: 'Authentication Failure'}),
)


class ClassfulCrawlerTests(unittest.TestCase):
    """Each crawler against its RFC and its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        for package, module, name, _ in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.{package}.{module}'), name)
            with self.subTest(crawler=f'{package}.{name}'):
                self.assertIsNone(getattr(crawler, 'LINK', None))
                committed = ROOT / 'pcapkit' / 'const' / package / f'{module}.py'
                self.assertEqual(render(crawler), committed.read_text(encoding='utf-8'))

    def test_data_is_the_rfcs(self) -> None:
        """Every other code in range is undefined, so unregistered; one past an octet is refused."""
        for package, module, name, names in CRAWLERS:
            data = importlib.import_module(f'pcapkit.vendor.{package}.{module}').DATA
            enum = getattr(importlib.import_module(f'pcapkit.const.{package}.{module}'), name)
            with self.subTest(enum=f'{package}.{name}'):
                self.assertEqual({code: entry[0] for code, entry in data.items()}, names)
                self.assertEqual([member.value for member in enum], list(names))
                undefined = max(names) + 1
                self.assertEqual((enum.get(undefined).name, enum.get(undefined)), ('Unassigned', undefined))
                self.assertNotIn(undefined, enum._value2member_map_)  # pylint: disable=protected-access
                with self.assertRaises(ValueError):
                    enum(256)

    def test_codes_the_rfcs_assign_otherwise_than_iana(self) -> None:
        """IANA's BGP-4 names for these codes are not BGP-2's or BGP-3's."""
        from pcapkit.const.bgp.open_message_error import OpenMessageError as BGP4_OpenMessageError
        from pcapkit.const.bgp.path_attribute import PathAttribute as BGP4_PathAttribute
        from pcapkit.const.bgp.update_message_error import UpdateMessageError as BGP4_UpdateMessageError
        from pcapkit.const.bgpv2.open_message_error import OpenMessageError as BGP2_OpenMessageError
        from pcapkit.const.bgpv2.path_attribute import PathAttribute as BGP2_PathAttribute
        from pcapkit.const.bgpv2.update_message_error import UpdateMessageError as BGP2_UpdateMessageError
        from pcapkit.const.bgpv3.open_message_error import OpenMessageError as BGP3_OpenMessageError

        for ours, iana, value in ((BGP2_OpenMessageError, BGP4_OpenMessageError, 3),
                                  (BGP3_OpenMessageError, BGP4_OpenMessageError, 4),
                                  (BGP2_UpdateMessageError, BGP4_UpdateMessageError, 7),
                                  (BGP2_PathAttribute, BGP4_PathAttribute, 4),
                                  (BGP2_PathAttribute, BGP4_PathAttribute, 5)):
            with self.subTest(enum=ours.__module__, value=value):
                self.assertNotEqual(ours(value).name, iana(value).name)

    def test_exports(self) -> None:
        for package in ('bgpv2', 'bgpv3'):
            const = importlib.import_module(f'pcapkit.const.{package}')
            vendor = importlib.import_module(f'pcapkit.vendor.{package}')
            with self.subTest(package=package):
                self.assertEqual(vendor.__all__, const.__all__)
                for name in vendor.__all__:
                    self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
