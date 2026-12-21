# -*- coding: utf-8 -*-
"""GitHub issue #2985: the crawler of IANA's P-Type registry, of RSVP's policy elements.

:class:`~pcapkit.vendor.rsvp.p_type.PType` reads ``cops-parameters-19.csv``, the P-types RFC 2750
section 5 has IANA keep, whose codes are hexadecimal. The fixture is that CSV as IANA served it,
fed through the crawler's own ``request``, ``count`` and ``process`` with no network call, and
rendering it reproduces the committed :mod:`pcapkit.const.rsvp.p_type`.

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

#: ``cops-parameters-19.csv``, the P-types, whole.
P_TYPE = (
    'P-Type,Description,Reference\r\n'
    '0x01,PREEMPTION_PRI,[RFC 3181]\r\n'
    '0x02,AUTH_USER,[RFC 3182]\r\n'
    '0x03,AUTH_APP,[RFC 3182]\r\n'
    '0x04,AUTH_SESSION,[RFC 3520]\r\n'
    '0x05,ADMISSION_PRI,[RFC 6401]\r\n'
    '0x06,APP_RESOURCE_PRI,[RFC 6401]\r\n'
    '0x07,REC_PROXY_CONTROL,[RFC 5946]\r\n'
)

#: The members, as the registry names and numbers them.
MEMBERS = [('PREEMPTION_PRI', 1), ('AUTH_USER', 2), ('AUTH_APP', 3), ('AUTH_SESSION', 4), ('ADMISSION_PRI', 5),
           ('APP_RESOURCE_PRI', 6), ('REC_PROXY_CONTROL', 7)]


@unittest.skipUnless(all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS),
                     f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class PTypeCrawlerTests(unittest.TestCase):
    """The crawler's registry, members and fallback, and the module it writes."""

    def test_it_reads_the_hexadecimal_registry(self) -> None:
        from pcapkit.vendor.rsvp import RSVP_PType
        from pcapkit.vendor.rsvp.p_type import PType

        self.assertIs(RSVP_PType, PType)
        self.assertEqual(PType.LINK, 'https://www.iana.org/assignments/cops-parameters/cops-parameters-19.csv')
        vendor, data = make_crawler(PType, P_TYPE)
        enum, miss = vendor.process(data)
        self.assertEqual([entry.split('\n    ')[-1] for entry in enum], [f'{name} = {code}' for name, code in MEMBERS])
        self.assertEqual(enum[0].split('\n')[0], '#: PREEMPTION_PRI [:rfc:`3181`]')
        self.assertEqual(miss, ["return cls._unregistered_member(value, 'Unassigned')"])

    def test_regeneration_reproduces_the_committed_constant_file(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.rsvp.p_type')
        vendor, data = make_crawler(crawler.PType, P_TYPE)
        committed = (ROOT / 'pcapkit' / 'const' / 'rsvp' / 'p_type.py').read_text(encoding='utf-8')
        self.assertEqual(normalize(vendor.context(data)), committed,
                         'regenerating pcapkit/const/rsvp/p_type.py would change it; run '
                         '`python -m pcapkit.vendor.rsvp.p_type` and commit the result')


class PTypeRegistryTests(unittest.TestCase):
    """The generated registry resolves every P-Type its 16-bit field carries."""

    def test_every_value_resolves(self) -> None:
        from pcapkit.const.rsvp import RSVP_PType
        from pcapkit.const.rsvp.p_type import PType
        from pcapkit.utilities.exceptions import EnumValueError

        self.assertIs(RSVP_PType, PType)
        self.assertEqual([(member.name, int(member)) for member in PType], MEMBERS)
        names = dict((code, name) for name, code in MEMBERS)
        for value in (0, *range(1, 9), 49151, 49152, 53247, 53248, 0xFFFF):
            with self.subTest(value=value):
                member = PType.get(value)
                self.assertEqual((int(member), member.name), (value, names.get(value, 'Unassigned')))
        for value in (-1, 0x10000):
            with self.subTest(refused=value), self.assertRaises(ValueError):
                PType.get(value)
            with self.subTest(called=value), self.assertRaisesRegex(ValueError, rf'^{value} is not a valid PType$'):
                PType(value)
        with self.assertRaisesRegex(EnumValueError, r'^65536 is not a valid PType$'):
            PType.register(0x10000, 'Type_65536')


if __name__ == '__main__':
    unittest.main()
