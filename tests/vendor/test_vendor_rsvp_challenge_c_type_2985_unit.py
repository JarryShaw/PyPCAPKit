# -*- coding: utf-8 -*-
"""GitHub issue #2985: the crawler of IANA's C-Type registry for CHALLENGE, Class-Num 64.

:class:`~pcapkit.vendor.rsvp.challenge_c_type.ChallengeCType` reads ``rsvp-parameters-47.csv``,
which lists C-Type 1 alone (RFC 2747 section 4.3). The fixture is that CSV as IANA served it,
fed through the crawler's own ``request``, ``count`` and ``process`` with no network call, and
rendering it reproduces the committed :mod:`pcapkit.const.rsvp.challenge_c_type`.

The suite is unit-tier (see :mod:`tests._tiers`): it reads no capture and makes no network call.

"""
from __future__ import annotations

import importlib.util
import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): renders a constant module from recorded data, which the vendor
#: scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: ``rsvp-parameters-47.csv``, the C-Types of CHALLENGE, whole.
CHALLENGE_C_TYPE = (
    'Value,Description,Reference\r\n'
    '1,Type 1 Challenge Value,[RFC 2747]\r\n'
)


@unittest.skipUnless(all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS),
                     f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class ChallengeCTypeCrawlerTests(unittest.TestCase):
    """The crawler's registry, members and fallback, and the module it writes."""

    def test_it_reads_the_challenge_registry(self) -> None:
        from pcapkit.vendor.rsvp import RSVP_ChallengeCType
        from pcapkit.vendor.rsvp.challenge_c_type import ChallengeCType
        from pcapkit.vendor.rsvp.session_c_type import SessionCType

        self.assertIs(RSVP_ChallengeCType, ChallengeCType)
        self.assertTrue(issubclass(ChallengeCType, SessionCType))
        self.assertEqual(ChallengeCType.LINK,
                         'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-47.csv')
        vendor, data = make_crawler(ChallengeCType, CHALLENGE_C_TYPE)
        enum, miss = vendor.process(data)
        self.assertEqual([entry.split('\n    ')[-1] for entry in enum], ['Type_1_Challenge_Value = 1'])
        self.assertEqual(enum[0].split('\n')[0], '#: Type 1 Challenge Value [:rfc:`2747`]')
        self.assertEqual(miss, ["return cls._unregistered_member(value, 'Unassigned')"])

    def test_regeneration_reproduces_the_committed_constant_file(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.rsvp.challenge_c_type')
        vendor, data = make_crawler(crawler.ChallengeCType, CHALLENGE_C_TYPE)
        committed = (ROOT / 'pcapkit' / 'const' / 'rsvp' / 'challenge_c_type.py').read_text(encoding='utf-8')
        self.assertEqual(normalize(vendor.context(data)), committed,
                         'regenerating pcapkit/const/rsvp/challenge_c_type.py would change it; run '
                         '`python -m pcapkit.vendor.rsvp.challenge_c_type` and commit the result')


class ChallengeCTypeRegistryTests(unittest.TestCase):
    """The generated registry resolves every C-Type its 8-bit field carries."""

    def test_every_value_resolves(self) -> None:
        from pcapkit.const.rsvp import RSVP_ChallengeCType
        from pcapkit.const.rsvp.challenge_c_type import ChallengeCType
        from pcapkit.utilities.exceptions import EnumValueError

        self.assertIs(RSVP_ChallengeCType, ChallengeCType)
        self.assertEqual([(member.name, int(member)) for member in ChallengeCType], [('Type_1_Challenge_Value', 1)])
        for value in range(0x100):
            with self.subTest(value=value):
                member = ChallengeCType.get(value)
                self.assertEqual((int(member), member.name),
                                 (value, 'Type_1_Challenge_Value' if value == 1 else 'Unassigned'))
        for value in (-1, 0x100):
            with self.subTest(refused=value), self.assertRaises(ValueError):
                ChallengeCType.get(value)
            # NOTE: A call reaches ``_missing_``, which ``get`` leaves to ``_validate_value``.
            with self.subTest(called=value), self.assertRaisesRegex(ValueError, rf'^{value} is not a valid ChallengeCType$'):
                ChallengeCType(value)
        with self.assertRaises(KeyError):
            ChallengeCType.get('Type_2_Challenge_Value')
        with self.assertRaisesRegex(EnumValueError, r'^256 is not a valid ChallengeCType$'):
            ChallengeCType.register(0x100, 'Type_256')


if __name__ == '__main__':
    unittest.main()
