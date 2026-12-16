# -*- coding: utf-8 -*-
"""GitHub issue #2974: the EAP and EAPOL crawlers.

The EAP crawlers read IANA's ``eap-numbers`` registry. Each fixture is an excerpt of
its CSV, read on 2026-12-14, fed through the crawler's own ``request``, ``count``
and ``process`` with no network call. The EAPOL crawler reads a ``DATA`` literal of
the :ieee:`802.1X-2020` Packet Types instead, so running it is a no-op against the
committed constant module, as ``test_vendor_llc_2936_unit.py`` pins the LLC ones.

The suite is unit-tier (see :mod:`tests._tiers`): it reads no capture and makes
no network call.

"""
from __future__ import annotations

import importlib
import importlib.util
import pathlib
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): renders constant modules from recorded data, which the vendor
#: scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Repository root, i.e. the grandparent of the directory holding this file.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: An excerpt of ``eap-numbers-1.csv``, EAP Packet Codes.
CODE = (
    'Code,Description,Reference\r\n'
    '1,Request,[RFC3748]\r\n'
    '4,Failure,[RFC3748]\r\n'
    '5,Initiate,[RFC6696]\r\n'
    '7-255,Unassigned,\r\n'
)

#: An excerpt of ``eap-numbers-4.csv``, EAP Method Types.
METHOD_TYPE = (
    'Value,Description,Reference\r\n'
    '0,Reserved,\r\n'
    '1,Identity,[RFC 3748]\r\n'
    '7,Allocated,[RFC 3748]\r\n'
    '8,Allocated,[RFC 3748]\r\n'
    '20,Unassigned,\r\n'
    '23,EAP-AKA Authentication,[RFC 4187]\r\n'
    "50,EAP-AKA',[RFC 9048]\r\n"
    '58-191,Unassigned,\r\n'
    '254,Reserved for the Expanded Type,[RFC 3748]\r\n'
    '255,Experimental,[RFC 3748]\r\n'
    '256-4294967295,Unassigned,\r\n'
)


def _normalize(context: 'str') -> 'str':
    """Apply the whitespace normalisation the generator writes files through."""
    lines = []  # type: list[str]
    for line in context.splitlines():
        if line:
            if line.strip():
                lines.append(line.rstrip())
        else:
            lines.append(line)
    return '\n'.join(lines) + '\n'


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class EAPCrawlerTests(unittest.TestCase):
    """The rendered EAP members and ranges, line by line."""

    @staticmethod
    def _process(cls: 'Any', text: 'str') -> 'tuple[list[str], list[str]]':
        """``process`` as ``__init__`` would run it, without the fetch and the write."""
        vendor = cls.__new__(cls)
        vendor.NAME = cls.__name__
        vendor.DOCS = cls.__doc__
        lines = vendor.request(text)
        vendor.record = vendor.count(lines)
        return vendor.process(lines)

    def test_packet_codes(self) -> None:
        from pcapkit.vendor.eap.code import Code

        enum, miss = self._process(Code, CODE)
        self.assertEqual([entry.split('\n    ')[-1] for entry in enum],
                         ['Request = 1', 'Failure = 4', 'Initiate = 5'])
        self.assertEqual(enum[2].split('\n')[0], '#: Initiate [:rfc:`6696`]')
        self.assertEqual(miss, ['if 7 <= value <= 255:', '    #: Unassigned',
                                "    return cls._unregistered_member(value, 'Unassigned')"])

    def test_method_types(self) -> None:
        """A name IANA repeats takes its value, and the prime of ``EAP-AKA'`` is spelled out."""
        from pcapkit.vendor.eap.method_type import MethodType

        enum, miss = self._process(MethodType, METHOD_TYPE)
        self.assertEqual([entry.split('\n    ')[-1] for entry in enum], [
            'Reserved_0 = 0',
            'Identity = 1',
            'Allocated_7 = 7',
            'Allocated_8 = 8',
            'Unassigned_20 = 20',
            'EAP_AKA_Authentication = 23',
            'EAP_AKA_prime = 50',
            'Reserved_for_the_Expanded_Type = 254',
            'Experimental = 255',
        ])
        self.assertEqual(enum[6].split('\n')[0], "#: EAP-AKA' [:rfc:`9048`]")
        self.assertEqual(miss[0::3], ['if 58 <= value <= 191:', 'if 256 <= value <= 4294967295:'])


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class EAPOLCrawlerTests(unittest.TestCase):
    """The EAPOL Packet Types, which the crawler reads from its ``DATA`` literal."""

    def _crawler(self) -> 'Any':
        """The crawler class, skipping when it was imported from another tree."""
        vendor_module = importlib.import_module('pcapkit.vendor.eapol.packet_type')
        const_module = importlib.import_module('pcapkit.const.eapol.packet_type')
        for found in (vendor_module, const_module):
            resolved = pathlib.Path(found.__file__).resolve()
            if ROOT not in resolved.parents:
                self.skipTest(f'{found.__name__} was imported from {resolved}, which is outside '
                              f'{ROOT}; install this checkout with `pip install -e .`')
        return vendor_module.PacketType

    def test_regeneration_reproduces_the_committed_constant_file(self) -> None:
        klass = self._crawler()
        vendor = klass.__new__(klass)
        vendor.NAME = klass.__name__
        vendor.DOCS = klass.__doc__
        vendor.record = vendor.count(vendor.request())
        generated = _normalize(vendor.context(vendor.request()))
        path = ROOT / 'pcapkit' / 'const' / 'eapol' / 'packet_type.py'
        self.assertEqual(generated, path.read_text(encoding='utf-8'),
                         f'regenerating {path.relative_to(ROOT)} would change it; run the crawler '
                         'packet_type and commit the result')

    def test_the_crawler_has_no_link(self) -> None:
        klass = self._crawler()
        self.assertIsNone(klass.LINK)
        self.assertIs(klass.__new__(klass)._request(),  # pylint: disable=protected-access
                      importlib.import_module(klass.__module__).DATA)


class EAPRegistryTests(unittest.TestCase):
    """The ranges each registry leaves unassigned."""

    def test_every_packet_type_resolves(self) -> None:
        """A type :ieee:`802.1X-2020` does not assign is reserved."""
        from pcapkit.const.eapol.packet_type import PacketType

        self.assertEqual([int(member) for member in PacketType], list(range(9)))
        for value in range(0x100):
            with self.subTest(value=hex(value)):
                member = PacketType(value)
                self.assertEqual(int(member), value)
                if value > 8:
                    self.assertEqual(member.name, 'Reserved')
        for value in (-1, 0x100):
            with self.assertRaises(ValueError):
                PacketType(value)

    def test_method_types_span_the_expanded_type_space(self) -> None:
        """IANA leaves every value past 255 unassigned, up to the 32-bit Vendor-Type."""
        from pcapkit.const.eap.method_type import MethodType

        for value in (58, 191, 192, 253, 256, 0xFFFFFFFF):
            with self.subTest(value=value):
                self.assertEqual(MethodType(value).name, 'Unassigned')
        for value in (-1, 0x100000000):
            with self.assertRaises(ValueError):
                MethodType(value)
        self.assertEqual(MethodType(50).name, 'EAP_AKA_prime')
