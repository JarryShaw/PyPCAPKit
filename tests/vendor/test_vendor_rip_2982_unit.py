# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.rip` crawlers render the committed modules (#2982).

The crawlers read IANA's ``rip-types`` registry: the RIP commands, the Address
Family Identifiers, the Authentication Types and the RIPng commands. Each fixture is
its CSV export, split at the CRLF record separators as
:meth:`Vendor.request <pcapkit.vendor.default.Vendor.request>` splits it. Nothing is
fetched or written.

"""
from __future__ import annotations

import importlib.util
import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: IANA's ``rip-types-1.csv``, the RIP commands.
COMMANDS = [
    'Value,Description,Reference,Notes',
    '0,Invalid,,',
    '1,Request,[RFC 1058],',
    '2,Response,[RFC 1058],',
    '3,TraceOn,[RFC 1058],',
    '4,TraceOff,[RFC 1058],',
    '5,Reserved,[RFC 1058],',
    '6,Triggered Request,[RFC 1582],"There are widely deployed implementations that don\'t support Triggered '
    'UDP that use value 6 = ""Poll Entry"" (undocumented)"',
    '7,Triggered Response,[RFC 1582],',
    '8,Triggered Acknowledgement,[RFC 1582],',
    '9,Update Request,[RFC 2091],',
    '10,Update Response,[RFC 2091],',
    '11,Update Acknowledge,[RFC 2091],',
    '12-254,Unassigned,,',
]

#: IANA's ``rip-types-3.csv``, the Address Family Identifiers; the description of
#: ``0`` holds a line break inside its quotes.
ADDRESS_FAMILIES = [
    'Value,Description,Reference,Notes',
    '0,"assigned but, unspecified. Associated full route  \ntable exchange",[RFC 1058],',
    '1,Unassigned,,',
    '2,IP,[RFC 1058],',
    '3-65534,Unassigned,,',
    '65535,Authentication present,[RFC 1388],This is represented in hex as 0xFFFF in Section 3.1',
]

#: IANA's ``rip-types-4.csv``, the Authentication Types.
AUTHENTICATIONS = [
    'Value,Description,Reference,Notes',
    '0,none,,',
    '1,Authentication Trailer,[RFC 4822],Only used with Cryptographic Hash Function',
    '2,Plain-text password,[RFC 1388],',
    '3,Cryptographic Hash Function,[RFC 4822],Requires Authentication Trailer',
    '4-65534,Unassigned,,',
]

#: IANA's ``rip-types-5.csv``, the RIPng commands.
RIPNG_COMMANDS = [
    'Value,Description,Reference,Notes',
    '1,Request,[RFC 2080],',
    '2,Response,[RFC 2080],',
    '3-255,Unassigned,,',
]

#: Each crawler's module, its class name, its registry's number and its fixture.
CRAWLERS = (
    ('command', 'Command', 1, COMMANDS),
    ('address_family', 'AddressFamily', 3, ADDRESS_FAMILIES),
    ('authentication', 'Authentication', 4, AUTHENTICATIONS),
    ('ripng_command', 'RIPngCommand', 5, RIPNG_COMMANDS),
)


def _render(crawler: 'type', data: 'list[str]') -> 'str':
    """The module ``crawler`` writes from ``data``, as :meth:`Vendor.__init__
    <pcapkit.vendor.default.Vendor.__init__>` writes it, with no fetch and no write."""
    from tests.vendor._crawler import normalize

    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    self.record = self.count(data)
    return normalize(self.context(data))


def _committed(module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const.rip` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'rip' / f'{module}.py').read_text(encoding='utf-8')


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class RIPCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        import importlib

        for module, name, _, data in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.rip.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(_render(crawler, data), _committed(module))

    def test_family_0_is_named_unspecified(self) -> None:
        """Its description is a sentence, which no other code's is."""
        from pcapkit.vendor.rip.address_family import AddressFamily

        crawler = object.__new__(AddressFamily)
        crawler.record = crawler.count(ADDRESS_FAMILIES)
        self.assertEqual(crawler.rename('assigned but, unspecified', '0'), 'Unspecified')
        self.assertEqual(crawler.rename('Unassigned', '1'), 'Unassigned_1')
        self.assertEqual(crawler.rename('IP', '2'), 'IP')

    def test_links(self) -> None:
        import importlib

        for module, name, number, _ in CRAWLERS:
            crawler = getattr(importlib.import_module(f'pcapkit.vendor.rip.{module}'), name)
            with self.subTest(crawler=name):
                self.assertEqual(crawler.LINK, f'https://www.iana.org/assignments/rip-types/rip-types-{number}.csv')

    def test_exports(self) -> None:
        import pcapkit.const.rip as const
        import pcapkit.vendor.rip as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


class RegistryTests(unittest.TestCase):
    """The committed enumerations resolve each value IANA lists, and refuse the rest."""

    def test_every_listed_value_resolves(self) -> None:
        from pcapkit.const.rip.address_family import AddressFamily
        from pcapkit.const.rip.authentication import Authentication
        from pcapkit.const.rip.command import Command
        from pcapkit.const.rip.ripng_command import RIPngCommand

        for enum, values, names in (
                (Command, range(255), {0: 'Invalid', 6: 'Triggered_Request', 11: 'Update_Acknowledge',
                                       12: 'Unassigned', 254: 'Unassigned'}),
                (RIPngCommand, range(1, 256), {1: 'Request', 2: 'Response', 3: 'Unassigned', 255: 'Unassigned'}),
                (AddressFamily, (0, 1, 2, 3, 0xFFFE, 0xFFFF), {0: 'Unspecified', 2: 'IP', 3: 'Unassigned',
                                                                0xFFFF: 'Authentication_present'}),
                (Authentication, (0, 1, 2, 3, 4, 0xFFFE), {1: 'Authentication_Trailer', 2: 'Plain_text_password',
                                                           3: 'Cryptographic_Hash_Function', 4: 'Unassigned'}),
        ):
            for value in values:
                with self.subTest(enum=enum.__name__, value=value):
                    member = enum.get(value)
                    self.assertEqual(int(member), value)
                    if value in names:
                        self.assertEqual(member.name, names[value])

    def test_a_value_iana_lists_nowhere_is_refused(self) -> None:
        """No row holds RIP command 255, RIPng command 0 or Authentication Type ``0xFFFF``."""
        from pcapkit.const.rip.address_family import AddressFamily
        from pcapkit.const.rip.authentication import Authentication
        from pcapkit.const.rip.command import Command
        from pcapkit.const.rip.ripng_command import RIPngCommand

        for enum, value in ((Command, 255), (Command, 256), (Command, -1), (RIPngCommand, 0), (RIPngCommand, 256),
                            (AddressFamily, 0x10000), (Authentication, 0xFFFF), (Authentication, 0x10000)):
            with self.subTest(enum=enum.__name__, value=value), self.assertRaises(ValueError):
                enum.get(value)


if __name__ == '__main__':
    unittest.main()
