# -*- coding: utf-8 -*-
"""GitHub issue #2985: the RSVP crawlers, and the C-Type registries the dissector reads by.

The crawlers read IANA's ``rsvp-parameters`` registry. Each fixture is an excerpt of
its CSV, fed through the crawler's own ``request``, ``count`` and ``process`` with no
network call. IANA keeps the C-Types of each class as a registry of its own, whose
crawlers resolve a value it does not list as ``Unassigned``.
:class:`CTypeRegistryTests` holds the registry
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` reads each class's C-Type
by to the one IANA titles with that class.

The suite is unit-tier (see :mod:`tests._tiers`): it reads no capture and makes
no network call.

"""
from __future__ import annotations

import importlib
import importlib.util
import pathlib
import re
import unittest
from typing import TYPE_CHECKING

from tests.vendor._crawler import make_crawler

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

#: An excerpt of ``rsvp-parameters-2.csv``, Message Types.
MESSAGE_TYPE = (
    'Value,Message Type,Reference\r\n'
    '0,Reserved,\r\n'
    '1,Path,[RFC 2205]\r\n'
    '11,Unassigned,\r\n'
    '20,Hello,[RFC 3209]\r\n'
    '68-255,Unassigned,\r\n'
)

#: An excerpt of ``rsvp-parameters-4.csv``, Class Names, Class Numbers, and Class Types.
CLASS_NUM = (
    'Class Number,Class Name,Reference\r\n'
    '0,NULL,[RFC 2205]\r\n'
    '2,unassigned,\r\n'
    '26-29,Unassigned,\r\n'
    '65,DIFF-SERV,[RFC 3270]\r\n'
    '252-255,Reserved for Private Use,[RFC 3936]\r\n'
)

#: An excerpt of ``rsvp-parameters-6.csv``, the C-Types of SESSION.
SESSION_C_TYPE = (
    'Value,Description,Reference\r\n'
    '1,IPv4,[RFC 2205]\r\n'
    '3,IPv4/GPI,[RFC 2207]\r\n'
    '5,unassigned,[Internet_Assigned_Nu]\r\n'
    '7,LSP Tunnel IPv4,[RFC 3209]\r\n'
    '12,UNI_IPv6 SESSION object (ASON),[RFC 3474]\r\n'
)

#: The tail of each missing-value branch, the fallback resolving a value no range holds.
FALLBACK = "return cls._unregistered_member(value, 'Unassigned')"


def _members(enum: 'list[str]') -> 'list[str]':
    """The member line of each rendered entry."""
    return [entry.split('\n    ')[-1] for entry in enum]


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class RSVPCrawlerTests(unittest.TestCase):
    """The rendered RSVP members and ranges, line by line."""

    def test_message_types(self) -> None:
        from pcapkit.vendor.rsvp.message_type import MessageType

        vendor, data = make_crawler(MessageType, MESSAGE_TYPE)
        enum, miss = vendor.process(data)
        self.assertEqual(_members(enum), ['Reserved_0 = 0', 'Path = 1', 'Unassigned_11 = 11', 'Hello = 20'])
        self.assertEqual(enum[1].split('\n')[0], '#: Path [:rfc:`2205`]')
        self.assertEqual(miss, ['if 68 <= value <= 255:', '    #: Unassigned', f'    {FALLBACK}'])

    def test_class_numbers(self) -> None:
        from pcapkit.vendor.rsvp.class_num import ClassNum

        vendor, data = make_crawler(ClassNum, CLASS_NUM)
        enum, miss = vendor.process(data)
        self.assertEqual(_members(enum), ['NULL = 0', 'unassigned_2 = 2', 'DIFF_SERV = 65'])
        self.assertEqual(miss, [
            'if 26 <= value <= 29:', '    #: Unassigned', f'    {FALLBACK}',
            'if 252 <= value <= 255:', '    #: Reserved for Private Use [:rfc:`3936`]',
            "    return cls._unregistered_member(value, 'Reserved_for_Private_Use')",
        ])

    def test_a_c_type_its_registry_does_not_list_is_unassigned(self) -> None:
        """Each C-Type crawler inherits SESSION's, and with it the fallback."""
        from pcapkit.vendor.rsvp import session_c_type

        vendor, data = make_crawler(session_c_type.SessionCType, SESSION_C_TYPE)
        enum, miss = vendor.process(data)
        self.assertEqual(_members(enum), ['IPv4 = 1', 'IPv4_GPI = 3', 'unassigned_5 = 5', 'LSP_Tunnel_IPv4 = 7',
                                          'UNI_IPv6_SESSION_object = 12'])
        self.assertEqual(miss, [FALLBACK])
        for path in sorted((ROOT / 'pcapkit' / 'vendor' / 'rsvp').glob('*_c_type.py')):
            module = importlib.import_module(f'pcapkit.vendor.rsvp.{path.stem}')
            with self.subTest(crawler=path.stem):
                self.assertTrue(issubclass(getattr(module, module.__all__[0]), session_c_type.SessionCType))


class CTypeRegistryTests(unittest.TestCase):
    """``RSVP`` reads each class's C-Types by the registry IANA titles with that class."""

    #: The class a C-Type registry's title names, as its generated class docstring repeats it.
    TITLE = re.compile(r'^    """\[(?P<name>\w+)\] RSVP Class Types or C-Types - (?P<code>\d+) (?P<klass>\w+)"""$',
                       re.MULTILINE)

    def test_each_class_reads_the_registry_titled_with_it(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.protocol import _C_TYPES

        titled = {}  # type: dict[Any, Any]
        for path in sorted((ROOT / 'pcapkit' / 'const' / 'rsvp').glob('*.py')):
            match = self.TITLE.search(path.read_text(encoding='utf-8'))
            if match is not None:
                module = importlib.import_module(f'pcapkit.const.rsvp.{path.stem}')
                self.assertEqual(ClassNum(int(match['code'])).name, match['klass'])
                titled[ClassNum(int(match['code']))] = getattr(module, match['name'])
        self.assertGreater(len(titled), 0)
        self.assertEqual({code: registry.klass for code, registry in _C_TYPES.items()}, titled)

    def test_every_value_resolves(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.session_c_type import SessionCType

        for enum in (MessageType, ClassNum, SessionCType):
            for value in range(0x100):
                with self.subTest(enum=enum.__name__, value=value):
                    self.assertEqual(int(enum.get(value)), value)
            with self.assertRaises(ValueError):
                enum.get(0x100)
        self.assertEqual((MessageType.get(99).name, ClassNum.get(250).name, ClassNum.get(253).name,
                          SessionCType.get(99).name),
                         ('Unassigned', 'Unassigned', 'Reserved_for_Private_Use', 'Unassigned'))


if __name__ == '__main__':
    unittest.main()
