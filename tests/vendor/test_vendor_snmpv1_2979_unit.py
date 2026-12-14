# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.snmpv1` crawlers render the committed modules (#2979).

No IANA registry holds SNMPv1's codes, so each crawler reads a ``DATA`` literal
transcribed from RFC 1157. Nothing is fetched or written.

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
    ('pdu_type', 'PDUType'),
    ('error_status', 'ErrorStatus'),
    ('generic_trap', 'GenericTrap'),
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
    """The committed :mod:`pcapkit.const.snmpv1` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'snmpv1' / f'{module}.py').read_text(encoding='utf-8')


class SNMPv1CrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        import importlib

        for module, name in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.snmpv1.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(_render(crawler), _committed(module))

    def test_data_is_rfc_1157(self) -> None:
        """The ``PDUs`` tags of section 4.1, and the named numbers of sections 4.1.1 and 4.1.6."""
        from pcapkit.vendor.snmpv1.error_status import DATA as STATUS
        from pcapkit.vendor.snmpv1.generic_trap import DATA as TRAPS
        from pcapkit.vendor.snmpv1.pdu_type import DATA as TYPES

        self.assertEqual([name for name, _ in TYPES.values()],
                         ['GetRequest_PDU', 'GetNextRequest_PDU', 'GetResponse_PDU', 'SetRequest_PDU', 'Trap_PDU'])
        self.assertEqual(list(TYPES), list(range(5)))
        self.assertEqual([name for name, _ in STATUS.values()],
                         ['noError', 'tooBig', 'noSuchName', 'badValue', 'readOnly', 'genErr'])
        self.assertEqual(list(STATUS), list(range(6)))
        self.assertEqual([name for name, _ in TRAPS.values()],
                         ['coldStart', 'warmStart', 'linkDown', 'linkUp', 'authenticationFailure',
                          'egpNeighborLoss', 'enterpriseSpecific'])
        self.assertEqual(list(TRAPS), list(range(7)))

    def test_codes_left_undefined(self) -> None:
        """A tag of SNMPv2's PDUs, and any other code in range, is unassigned; none is negative."""
        from pcapkit.const.snmpv1.error_status import ErrorStatus
        from pcapkit.const.snmpv1.generic_trap import GenericTrap
        from pcapkit.const.snmpv1.pdu_type import PDUType

        for enum, value in ((PDUType, 5), (PDUType, 30), (ErrorStatus, 6), (ErrorStatus, 0x7FFFFFFF),
                            (GenericTrap, 7), (GenericTrap, 0x7FFFFFFF)):
            with self.subTest(enum=enum.__name__, value=value):
                self.assertEqual(enum(value).name, 'Unassigned')
                self.assertEqual(enum(value), value)
        for enum, value in ((PDUType, -1), (PDUType, 31), (ErrorStatus, -1), (ErrorStatus, 0x80000000),
                            (GenericTrap, -1), (GenericTrap, 0x80000000)):
            with self.subTest(enum=enum.__name__, value=value), self.assertRaises(ValueError):
                enum(value)

    def test_exports(self) -> None:
        import pcapkit.const.snmpv1 as const
        import pcapkit.vendor.snmpv1 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
