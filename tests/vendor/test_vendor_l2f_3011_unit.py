# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.l2f` crawlers render the committed modules (#3011).

RFC 2341 requests no IANA registry for L2F's codes, so each crawler reads a
``DATA`` literal transcribed from it. Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Each crawler's module, and its class name.
CRAWLERS = (
    ('protocol', 'Protocol'),
    ('message_type', 'MessageType'),
    ('conf_suboption', 'ConfSuboption'),
    ('open_suboption', 'OpenSuboption'),
    ('close_suboption', 'CloseSuboption'),
    ('auth_type', 'AuthType'),
    ('close_reason', 'CloseReason'),
)


def _render(crawler: 'type') -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, from its own ``DATA``, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    data = self._request()
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


def _committed(module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const.l2f` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'l2f' / f'{module}.py').read_text(encoding='utf-8')


class L2FCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        import importlib

        for module, name in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.l2f.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(_render(crawler), _committed(module))

    def test_data_is_the_rfc(self) -> None:
        """Sections 4.2.4, 4.4, 4.4.2, 4.4.4 and 4.4.5 of RFC 2341."""
        from pcapkit.vendor.l2f.auth_type import DATA as AUTH
        from pcapkit.vendor.l2f.close_reason import DATA as REASONS
        from pcapkit.vendor.l2f.close_suboption import DATA as CLOSE
        from pcapkit.vendor.l2f.conf_suboption import DATA as CONF
        from pcapkit.vendor.l2f.message_type import DATA as TYPES
        from pcapkit.vendor.l2f.open_suboption import DATA as OPEN
        from pcapkit.vendor.l2f.protocol import DATA as PROTOCOLS

        def names(data: 'dict[int, tuple[str, str]]') -> 'dict[int, str]':
            return {code: name for code, (name, _) in data.items()}

        self.assertEqual(names(PROTOCOLS), {0: 'L2F_ILLEGAL', 1: 'L2F_PROTO', 2: 'L2F_PPP', 3: 'L2F_SLIP'})
        self.assertEqual(names(TYPES), {0: 'Invalid', 1: 'L2F_CONF', 2: 'L2F_OPEN', 3: 'L2F_CLOSE',
                                        4: 'L2F_ECHO', 5: 'L2F_ECHO_RESP'})
        self.assertEqual(names(CONF), {2: 'L2F_CONF_NAME', 3: 'L2F_CONF_CHAL', 4: 'L2F_CONF_CLID'})
        self.assertEqual(names(OPEN), {1: 'L2F_OPEN_NAME', 2: 'L2F_OPEN_CHAL', 3: 'L2F_OPEN_RESP',
                                       4: 'L2F_ACK_LCP1', 5: 'L2F_ACK_LCP2', 6: 'L2F_OPEN_TYPE',
                                       7: 'L2F_OPEN_ID', 8: 'L2F_REQ_LCP0'})
        self.assertEqual(names(CLOSE), {1: 'L2F_CLOSE_WHY', 2: 'L2F_CLOSE_STR'})
        self.assertEqual(list(AUTH), [1, 2, 3, 4, 5])
        self.assertEqual(AUTH[4][0], 'PPP_None')
        self.assertEqual(list(REASONS), [1 << bit for bit in range(9)])

    def test_codes_left_undefined(self) -> None:
        from pcapkit.const.l2f.auth_type import AuthType
        from pcapkit.const.l2f.close_suboption import CloseSuboption
        from pcapkit.const.l2f.conf_suboption import ConfSuboption
        from pcapkit.const.l2f.message_type import MessageType
        from pcapkit.const.l2f.open_suboption import OpenSuboption
        from pcapkit.const.l2f.protocol import Protocol

        for enum, value in ((Protocol, 4), (MessageType, 6), (ConfSuboption, 1), (OpenSuboption, 9),
                            (CloseSuboption, 3), (AuthType, 0)):
            with self.subTest(enum=enum.__name__):
                self.assertEqual(enum(value).name, 'Unassigned')
                self.assertEqual(enum(value), value)
            with self.subTest(enum=enum.__name__, value=0x100), self.assertRaises(ValueError):
                enum(0x100)

    def test_close_reasons_are_a_mask(self) -> None:
        """A composite, and a bit in the vendors' ``0xFF000000``, are both reasons."""
        from pcapkit.const.l2f.close_reason import CloseReason

        both = CloseReason(0x00000003)
        self.assertIn(CloseReason.Authentication_failed, both)
        self.assertIn(CloseReason.Out_of_resources, both)
        self.assertEqual(CloseReason(0x01000000), 0x01000000)
        with self.assertRaises(ValueError):
            CloseReason(0x100000000)

    def test_exports(self) -> None:
        import pcapkit.const.l2f as const
        import pcapkit.vendor.l2f as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
