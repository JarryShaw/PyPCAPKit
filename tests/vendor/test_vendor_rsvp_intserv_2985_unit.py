# -*- coding: utf-8 -*-
"""GitHub issue #2985: the Integrated Services crawlers, and the registries they render.

The crawlers read IANA's ``integ-serv`` registry, whose Service Names and Parameter
Names an RSVP FLOWSPEC, SENDER_TSPEC or ADSPEC of C-Type 2 carries. Each fixture is
an excerpt of its CSV, fed through the crawler's own ``request``, ``count`` and
``process`` with no network call. IANA words value 0 as a parenthesised note alone,
and qualifies a parameter as local or composed in parentheses, which the crawlers
keep in the member names.

The suite is unit-tier (see :mod:`tests._tiers`): it reads no capture and makes
no network call.

"""
from __future__ import annotations

import importlib.util
import unittest

from tests.vendor._crawler import make_crawler

#: Test tier (#1958): renders constant modules from recorded data, which the vendor
#: scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: IANA's value 0, a note spanning two lines of its cell.
UNUSED = '0,"(Unused to allow the direct mapping of        \nparameter names to MIB object names)",[RFC 2216]\r\n'

#: An excerpt of ``integ-serv-2.csv``, Service Names.
SERVICE = (
    'Value,Description,Reference\r\n'
    f'{UNUSED}'
    '2,Guaranteed service,[RFC 2212]\r\n'
    '3-4,Unassigned,\r\n'
    '5,Controlled-load service,[RFC 2211]\r\n'
    '128-254,Experimental or private services,[RFC 2216]\r\n'
)

#: An excerpt of ``integ-serv-4.csv``, Parameter Names.
PARAMETER = (
    'Value,Description,Reference\r\n'
    f'{UNUSED}'
    '3,NUMBER_OF_IS_HOPS (local),[RFC 2215]\r\n'
    '4,NUMBER_OF_IS_HOPS (composed),[RFC 2215]\r\n'
    '127,TOKEN_BUCKET_TSPEC,[RFC 2215]\r\n'
    '128-254,Unassigned,[RFC 2216]\r\n'
)


def _members(enum: 'list[str]') -> 'list[str]':
    """The member line of each rendered entry."""
    return [entry.split('\n    ')[-1] for entry in enum]


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class IntServCrawlerTests(unittest.TestCase):
    """The rendered members and ranges, line by line."""

    def test_service_names(self) -> None:
        from pcapkit.vendor.rsvp.intserv_service import IntServService

        vendor, data = make_crawler(IntServService, SERVICE)
        enum, miss = vendor.process(data)
        self.assertEqual(_members(enum), ['Unused = 0', 'Guaranteed_service = 2', 'Controlled_load_service = 5'])
        self.assertEqual(enum[1].split('\n')[0], '#: Guaranteed service [:rfc:`2212`]')
        self.assertEqual(miss, [
            'if 3 <= value <= 4:', '    #: Unassigned', "    return cls._unregistered_member(value, 'Unassigned')",
            'if 128 <= value <= 254:', '    #: Experimental or private services [:rfc:`2216`]',
            "    return cls._unregistered_member(value, 'Experimental_or_private_services')",
        ])

    def test_a_parameter_keeps_its_qualifier(self) -> None:
        from pcapkit.vendor.rsvp.intserv_parameter import IntServParameter

        vendor, data = make_crawler(IntServParameter, PARAMETER)
        enum, miss = vendor.process(data)
        self.assertEqual(_members(enum), ['Unused = 0', 'NUMBER_OF_IS_HOPS_local = 3', 'NUMBER_OF_IS_HOPS_composed = 4',
                                          'TOKEN_BUCKET_TSPEC = 127'])
        self.assertEqual(enum[2].split('\n')[0], '#: NUMBER_OF_IS_HOPS (composed) [:rfc:`2215`]')
        self.assertEqual(miss, ['if 128 <= value <= 254:', '    #: Unassigned [:rfc:`2216`]',
                                "    return cls._unregistered_member(value, 'Unassigned')"])


class IntServRegistryTests(unittest.TestCase):
    """The generated registries, against the numbers RFC 2210 and RFC 2215 give."""

    def test_the_numbers_rsvp_carries(self) -> None:
        from pcapkit.const.rsvp.intserv_parameter import IntServParameter
        from pcapkit.const.rsvp.intserv_service import IntServService

        # The services of RFC 2210 section 3's objects, and the composed general parameters of its
        # ADSPEC and the Token Bucket TSpec, numbered in RFC 2215 section 3.
        self.assertEqual((IntServService.Generic, IntServService.Guaranteed_service,
                          IntServService.Controlled_load_service), (1, 2, 5))
        self.assertEqual((IntServParameter.NUMBER_OF_IS_HOPS_composed,
                          IntServParameter.AVAILABLE_PATH_BANDWIDTH_composed,
                          IntServParameter.MINIMUM_PATH_LATENCY_composed, IntServParameter.PATH_MTU_composed,
                          IntServParameter.TOKEN_BUCKET_TSPEC), (4, 6, 8, 10, 127))

    def test_every_value_resolves(self) -> None:
        from pcapkit.const.rsvp.intserv_parameter import IntServParameter
        from pcapkit.const.rsvp.intserv_service import IntServService

        for enum in (IntServService, IntServParameter):
            for value in range(0x100):
                with self.subTest(enum=enum.__name__, value=value):
                    self.assertEqual(int(enum.get(value)), value)
            with self.assertRaises(ValueError):
                enum.get(0x100)
        self.assertEqual((IntServService.get(3).name, IntServService.get(200).name, IntServParameter.get(130).name),
                         ('Unassigned', 'Experimental_or_private_services', 'Unassigned'))


if __name__ == '__main__':
    unittest.main()
