# -*- coding: utf-8 -*-
"""GitHub issue #3013: the MPLS label crawlers.

The crawlers read the two CSVs of IANA's ``mpls-label-values`` registry, the base
and the extended special-purpose labels. Each fixture is its CSV whole, fed
through the crawler's own ``request``, ``count`` and ``context`` with no network
call, and the module rendered from it is the committed one. A range IANA
describes in sentences is named by the first.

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

#: Test tier (#1958): renders each constant module from recorded data and compares
#: it with the committed file, which the vendor scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Repository root, i.e. the grandparent of the directory holding this file.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The distributions importing :mod:`pcapkit.vendor` with its crawlers needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: ``special-purpose.csv``, the Base Special-Purpose MPLS Label Values.
LABEL = (
    'Value,Description,Reference\r\n'
    '0,IPv4 Explicit NULL Label,[RFC 3032]\r\n'
    '1,Router Alert Label,[RFC 3032]\r\n'
    '2,IPv6 Explicit NULL Label,[RFC 3032]\r\n'
    '3,Implicit NULL Label,[RFC 3032]\r\n'
    '4,MPLS Network Actions,[RFC 9994]\r\n'
    '5-6,Unassigned,\r\n'
    '7,Entropy Label Indicator (ELI),[RFC 6790]\r\n'
    '8-12,Unassigned,\r\n'
    '13,Generic Associated Channel Label,[RFC 5586]\r\n'
    '14,OAM Alert Label,[RFC 3429]\r\n'
    '15,Extension Label (XL),[RFC 7274]; [RFC 9017]\r\n'
)

#: ``extended.csv``, the Extended Special-Purpose MPLS Label Values.
EXTENDED_LABEL = (
    'Value,Description,Reference\r\n'
    '0-15,Reserved. Never to be made available for allocation.,[RFC 7274]\r\n'
    '16,Metadata Label Indicator (MLI),[RFC 8595]\r\n'
    '17,Metadata Present Indicator (MPI),[RFC 8595]\r\n'
    '18,Flow-ID Label Indicator (FLI),[RFC 9714]\r\n'
    '19-239,Unassigned,\r\n'
    '240-255,Reserved for Experimental Use,[RFC 7274]\r\n'
    '256-1048575,Reserved. Not to be made available for allocation without a new Standards Track RFC '
    'to define an allocation policy.,[RFC 7274]\r\n'
)

#: Each crawler module under :mod:`pcapkit.vendor.mpls`, its class and its CSV.
CRAWLERS = (
    ('label', 'Label', LABEL),
    ('extended_label', 'ExtendedLabel', EXTENDED_LABEL),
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


def _members(enum: 'list[str]') -> 'list[str]':
    """The member line of each rendered entry."""
    return [entry.split('\n    ')[-1] for entry in enum]


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class MPLSCrawlerTests(unittest.TestCase):
    """The rendered MPLS label members and ranges, and the committed modules."""

    def _crawler(self, module: 'str', name: 'str') -> 'Any':
        """The crawler class, skipping when it was imported from another tree."""
        vendor_module = importlib.import_module(f'pcapkit.vendor.mpls.{module}')
        const_module = importlib.import_module(f'pcapkit.const.mpls.{module}')
        for found in (vendor_module, const_module):
            resolved = pathlib.Path(found.__file__).resolve()
            if ROOT not in resolved.parents:
                self.skipTest(f'{found.__name__} was imported from {resolved}, which is outside '
                              f'{ROOT}; install this checkout with `pip install -e .`')
        return getattr(vendor_module, name)

    @staticmethod
    def _vendor(klass: 'Any', text: 'str') -> 'tuple[Any, list[str]]':
        """A crawler instance with the attributes ``__init__`` would set, and its CSV lines."""
        vendor = klass.__new__(klass)
        vendor.NAME = klass.__name__
        vendor.DOCS = klass.__doc__
        lines = vendor.request(text)
        vendor.record = vendor.count(lines)
        return vendor, lines

    def test_regeneration_reproduces_the_committed_constant_files(self) -> None:
        for module, name, text in CRAWLERS:
            with self.subTest(crawler=name):
                vendor, lines = self._vendor(self._crawler(module, name), text)
                generated = _normalize(vendor.context(lines))
                path = ROOT / 'pcapkit' / 'const' / 'mpls' / f'{module}.py'
                self.assertEqual(generated, path.read_text(encoding='utf-8'),
                                 f'regenerating {path.relative_to(ROOT)} would change it; run '
                                 f'the crawler {module} and commit the result')

    def test_base_labels(self) -> None:
        vendor, lines = self._vendor(self._crawler('label', 'Label'), LABEL)
        enum, miss = vendor.process(lines)
        self.assertEqual(_members(enum), [
            'IPv4_Explicit_NULL_Label = 0', 'Router_Alert_Label = 1', 'IPv6_Explicit_NULL_Label = 2',
            'Implicit_NULL_Label = 3', 'MPLS_Network_Actions = 4', 'Entropy_Label_Indicator = 7',
            'Generic_Associated_Channel_Label = 13', 'OAM_Alert_Label = 14', 'Extension_Label = 15',
        ])
        self.assertEqual(enum[-1].split('\n')[0], '#: Extension Label (XL) [:rfc:`7274`][:rfc:`9017`]')
        self.assertEqual(miss[0::3], ['if 5 <= value <= 6:', 'if 8 <= value <= 12:'])
        self.assertEqual(vendor.PROTO_DEST[0].module, 'pcapkit.protocols.link.mpls.protocol')

    def test_extended_labels_name_a_range_by_its_first_sentence(self) -> None:
        vendor, lines = self._vendor(self._crawler('extended_label', 'ExtendedLabel'), EXTENDED_LABEL)
        enum, miss = vendor.process(lines)
        self.assertEqual(_members(enum), ['Metadata_Label_Indicator = 16', 'Metadata_Present_Indicator = 17',
                                          'Flow_ID_Label_Indicator = 18'])
        self.assertEqual([line for line in miss if line.startswith(('if ', '    return'))], [
            'if 0 <= value <= 15:', "    return cls._unregistered_member(value, 'Reserved')",
            'if 19 <= value <= 239:', "    return cls._unregistered_member(value, 'Unassigned')",
            'if 240 <= value <= 255:', "    return cls._unregistered_member(value, 'Reserved_for_Experimental_Use')",
            'if 256 <= value <= 1048575:', "    return cls._unregistered_member(value, 'Reserved')",
        ])
        self.assertEqual(vendor.safe_name('Reserved. Never to be made available for allocation.'), 'Reserved')
        self.assertEqual(vendor.safe_name('Flow-ID Label Indicator (FLI)'), 'Flow_ID_Label_Indicator')


class MPLSRegistryTests(unittest.TestCase):
    """The committed enumerations resolve every value of their 20-bit label space."""

    def test_every_base_label_resolves(self) -> None:
        from pcapkit.const.mpls.label import Label

        for value in range(16):
            with self.subTest(value=value):
                member = Label.get(value)
                self.assertEqual(int(member), value)
                if value in (5, 6, 8, 9, 10, 11, 12):
                    self.assertEqual(member.name, 'Unassigned')
        for value in (-1, 16):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Label(value)

    def test_every_extended_label_resolves(self) -> None:
        from pcapkit.const.mpls.extended_label import ExtendedLabel

        names = {0: 'Reserved', 15: 'Reserved', 16: 'Metadata_Label_Indicator', 18: 'Flow_ID_Label_Indicator',
                 19: 'Unassigned', 239: 'Unassigned', 240: 'Reserved_for_Experimental_Use',
                 255: 'Reserved_for_Experimental_Use', 256: 'Reserved', 0xFFFFF: 'Reserved'}
        for value, name in names.items():
            with self.subTest(value=value):
                member = ExtendedLabel.get(value)
                self.assertEqual((int(member), member.name), (value, name))
        for value in (-1, 0x100000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ExtendedLabel(value)
