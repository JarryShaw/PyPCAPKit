# -*- coding: utf-8 -*-
"""The ICMP and ICMPv6 code crawlers test IANA's ranges ahead of their ``Unassigned`` fill (#3778).

Each crawler is fed its registry as IANA serves it, split at its CRLF record separators
as :meth:`Vendor.request <pcapkit.vendor.default.Vendor.request>` splits it, and renders
the committed module. Given a range row as well, the module it renders is executed: a
value in the range takes the row's name, and one outside every range and member resolves
as ``Unassigned``. Nothing is fetched or written.

"""
from __future__ import annotations

import importlib.util
import unittest
from typing import TYPE_CHECKING

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs, as
#: :mod:`tests.vendor.test_ipx_packet_unit` checks them.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: ``package.module`` -> (class, the registry's CSV as IANA serves it, lines ended
#: ``\r\n``). The Destination Unreachable names that IANA wraps keep its line breaks.
REGISTRIES = {
    'icmp.destination_unreachable_code': ('DestinationUnreachableCode', (
        'Codes,Description,Reference',
        '0,Net Unreachable,[RFC 792]',
        '1,Host Unreachable,[RFC 792]',
        '2,Protocol Unreachable,[RFC 792]',
        '3,Port Unreachable,[RFC 792]',
        '4,"Fragmentation Needed and Don\'t\n        Fragment was Set",[RFC 792]',
        '5,Source Route Failed,[RFC 792]',
        '6,Destination Network Unknown,[RFC 1122]',
        '7,Destination Host Unknown,[RFC 1122]',
        '8,Source Host Isolated,[RFC 1122]',
        '9,"Communication with Destination\n        Network is Administratively Prohibited",[RFC 1122]',
        '10,"Communication with Destination Host is\n        Administratively Prohibited",[RFC 1122]',
        '11,"Destination Network Unreachable for Type\n        of Service",[RFC 1122]',
        '12,"Destination Host Unreachable for Type of\n        Service",[RFC 1122]',
        '13,Communication Administratively Prohibited,[RFC 1812]',
        '14,Host Precedence Violation,[RFC 1812]',
        '15,Precedence cutoff in effect,[RFC 1812]',
    )),
    'icmp.time_exceeded_code': ('TimeExceededCode', (
        'Codes,Description,Reference',
        '0,Time to Live exceeded in Transit,',
        '1,Fragment Reassembly Time Exceeded,',
    )),
    'icmp.parameter_problem_code': ('ParameterProblemCode', (
        'Codes,Description,Reference',
        '0,Pointer indicates the error,',
        '1,Missing a Required Option,[RFC 1108]',
        '2,Bad Length,',
    )),
    'icmpv6.destination_unreachable_code': ('DestinationUnreachableCode', (
        'Code,Name,Reference',
        '0,no route to destination,',
        '1,communication with destination administratively prohibited,',
        '2,beyond scope of source address,[RFC 4443]',
        '3,address unreachable,',
        '4,port unreachable,',
        '5,source address failed ingress/egress policy,[RFC 4443]',
        '6,reject route to destination,[RFC 4443]',
        '7,Error in Source Routing Header,[RFC 6550]; [RFC 6554]',
        '8,Headers too long,[RFC 8883]',
        '9,Error in P-Route,[RFC 9914]',
    )),
    # IANA exports this registry without a Reference column.
    'icmpv6.time_exceeded_code': ('TimeExceededCode', (
        'Code,Name',
        '0,hop limit exceeded in transit',
        '1,fragment reassembly time exceeded',
    )),
    'icmpv6.parameter_problem_code': ('ParameterProblemCode', (
        'Code,Name,Reference',
        '0,erroneous header field encountered,',
        '1,unrecognized Next Header type encountered,',
        '2,unrecognized IPv6 option encountered,',
        '3,IPv6 First Fragment has incomplete IPv6 Header Chain,[RFC 7112]',
        '4,SR Upper-layer Header Error,[RFC 8754]',
        '5,Unrecognized Next Header type encountered by intermediate node,[RFC 8883]',
        '6,Extension header too big,[RFC 8883]',
        '7,Extension header chain too long,[RFC 8883]',
        '8,Too many extension headers,[RFC 8883]',
        '9,Too many options in extension header,[RFC 8883]',
        '10,Option too big,[RFC 8883]',
    )),
}

#: The range row each registry is given, padded to its columns, and the values in it
#: and outside every range and member.
RANGE, INSIDE, OUTSIDE = '200-239,Reserved for Experimentation', (200, 220, 239), (199, 240, 255)


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class ICMPCodeFillOrderTests(unittest.TestCase):
    """Each code crawler against its registry, with and without a range row."""

    def _crawler(self, name: 'str', rows: 'tuple[str, ...]') -> 'tuple[Any, list[str]]':
        """The ``name`` crawler, set up on ``rows`` as IANA would serve them."""
        module, = import_from_checkout(self, f'pcapkit.vendor.{name}')
        return make_crawler(getattr(module, REGISTRIES[name][0]), ''.join(f'{row}\r\n' for row in rows))

    def test_each_registry_renders_the_committed_module(self) -> None:
        for name, (_, rows) in REGISTRIES.items():
            with self.subTest(module=name):
                vendor, lines = self._crawler(name, rows)
                package, module = name.split('.')
                committed = (ROOT / 'pcapkit' / 'const' / package / f'{module}.py').read_text(encoding='utf-8')
                self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_a_range_resolves_ahead_of_the_unassigned_fill(self) -> None:
        for name, (klass, rows) in REGISTRIES.items():
            with self.subTest(module=name):
                vendor, lines = self._crawler(name, (*rows, RANGE + ',' * (rows[0].count(',') - 1)))
                text = normalize(vendor.context(lines))
                namespace = {}  # type: dict[str, Any]
                exec(compile(text, f'<{name}>', 'exec'), namespace)  # nosec B102 # pylint: disable=exec-used
                registry = namespace[klass]
                for value in INSIDE:
                    with self.subTest(value=value):
                        self.assertEqual((registry(value).name, int(registry(value))),
                                         ('Reserved_for_Experimentation', value))
                for value in OUTSIDE:
                    with self.subTest(value=value):
                        self.assertEqual((registry(value).name, int(registry(value))), ('Unassigned', value))
                self.assertNotIn(INSIDE[0], registry._value2member_map_)


if __name__ == '__main__':
    unittest.main()
