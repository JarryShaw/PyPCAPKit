# -*- coding: utf-8 -*-
"""The ICMPv6 Code crawlers of types 138 to 140, 144 to 147, 160 and 161 render the committed modules (#3755).

Each crawler is fed its registry as IANA serves it, split at its CRLF record
separators as :meth:`Vendor.request <pcapkit.vendor.default.Vendor.request>` splits
it, through :class:`~pcapkit.vendor.icmpv6.type.Type`'s pipeline. Nothing is fetched
or written.

"""
from __future__ import annotations

import importlib
import importlib.util
import unittest
from unittest import mock

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs, as
#: :mod:`tests.vendor.test_ipx_packet_unit` checks them.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: Module -> (class, the registry's CSV as IANA serves it, lines ended ``\r\n``, and
#: value -> member name).
REGISTRIES = {
    # IANA exports this registry without a Reference column.
    'router_renumbering_code': ('RouterRenumberingCode', (
        'Code,Name',
        '0,Router Renumbering Command',
        '1,Router Renumbering Result',
        '255,Sequence Number Reset',
    ), {0: 'Router_Renumbering_Command', 1: 'Router_Renumbering_Result', 2: 'Unassigned',
        255: 'Sequence_Number_Reset'}),
    'node_information_query_code': ('NodeInformationQueryCode', (
        'Code,Name,Reference',
        '0,The Data field contains an IPv6 address which is the Subject of this Query.,[RFC 4620]',
        '1,"The Data field contains a name which is the Subject of this Query, or is empty, as in the case of a '
        'NOOP.",[RFC 4620]',
        '2,The Data field contains an IPv4 address which is the Subject of this Query.,[RFC 4620]',
    ), {0: 'The_Data_field_contains_an_IPv6_address_which_is_the_Subject_of_this_Query', 3: 'Unassigned'}),
    'node_information_response_code': ('NodeInformationResponseCode', (
        'Code,Name,Reference',
        '0,A successful reply.  The Reply Data field may or may not be empty.,[RFC 4620]',
        '1,The Responder refuses to supply the answer.  The Reply Data field will be empty.,[RFC 4620]',
        '2,The Qtype of the Query is unknown to the Responder.  The Reply Data field will be empty.,[RFC 4620]',
    ), {1: 'The_Responder_refuses_to_supply_the_answer_The_Reply_Data_field_will_be_empty', 3: 'Unassigned'}),
    'extended_echo_request_code': ('ExtendedEchoRequestCode', (
        'Code,Name,Reference',
        '0,No Error,[RFC 8335]',
        '1-255,Unassigned,',
    ), {0: 'No_Error', 1: 'Unassigned', 255: 'Unassigned'}),
    'extended_echo_reply_code': ('ExtendedEchoReplyCode', (
        'Code,Name,Reference',
        '0,No Error,[RFC 8335]',
        '1,Malformed Query,[RFC 8335]',
        '2,No Such Interface,[RFC 8335]',
        '3,No Such Table Entry,[RFC 8335]',
        '4,Multiple Interfaces Satisfy Query,[RFC 8335]',
        '5-255,Unassigned,',
    ), {0: 'No_Error', 4: 'Multiple_Interfaces_Satisfy_Query', 5: 'Unassigned', 255: 'Unassigned'}),
    # IANA lists each registry's code 0 without a name, and no Name column.
    'home_agent_address_discovery_request_code': ('HomeAgentAddressDiscoveryRequestCode', ('Code', '0'), {0: 'Unassigned', 255: 'Unassigned'}),
    'home_agent_address_discovery_reply_code': ('HomeAgentAddressDiscoveryReplyCode', ('Code', '0'), {0: 'Unassigned', 255: 'Unassigned'}),
    'mobile_prefix_solicitation_code': ('MobilePrefixSolicitationCode', ('Code', '0'), {0: 'Unassigned', 255: 'Unassigned'}),
    'mobile_prefix_advertisement_code': ('MobilePrefixAdvertisementCode', ('Code', '0'), {0: 'Unassigned', 255: 'Unassigned'}),
}

#: The crawlers of the registries IANA names no code of.
NAMELESS = ('home_agent_address_discovery_request_code', 'home_agent_address_discovery_reply_code',
            'mobile_prefix_solicitation_code', 'mobile_prefix_advertisement_code')


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class ICMPv6CodeCrawlerTests(unittest.TestCase):
    """Each crawler against its registry and the committed module."""

    def test_each_registry_renders_the_committed_module(self) -> None:
        for name, (klass, rows, _) in REGISTRIES.items():
            with self.subTest(module=name):
                module, = import_from_checkout(self, f'pcapkit.vendor.icmpv6.{name}')
                vendor, lines = make_crawler(getattr(module, klass), ''.join(f'{row}\r\n' for row in rows))
                committed = (ROOT / 'pcapkit' / 'const' / 'icmpv6' / f'{name}.py').read_text(encoding='utf-8')
                self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_router_renumbering_rows_gain_the_reference_column(self) -> None:
        module, base = import_from_checkout(self, 'pcapkit.vendor.icmpv6.router_renumbering_code',
                                            'pcapkit.vendor.icmpv6.type')
        rows = list(REGISTRIES['router_renumbering_code'][1])
        with mock.patch.object(base.Type, 'process', autospec=True, return_value=([], [])) as process:
            module.RouterRenumberingCode.process(object.__new__(module.RouterRenumberingCode), rows)
        self.assertEqual(process.call_args.args[1], [f'{row},' for row in rows])

    def test_a_nameless_row_is_dropped(self) -> None:
        for name in NAMELESS:
            module, = import_from_checkout(self, f'pcapkit.vendor.icmpv6.{name}')
            vendor = object.__new__(getattr(module, REGISTRIES[name][0]))
            for text, lines in (('Code\r\n0\r\n', ['Code']),
                                ('Code,Name,Reference\r\n0,,\r\n4, ,\r\n1,Named,\r\n',
                                 ['Code,Name,Reference', '1,Named,']),
                                (None, [])):
                with self.subTest(module=name, text=text):
                    self.assertEqual(vendor.request(text), lines)

    def test_the_values_resolve(self) -> None:
        for name, (klass, _, members) in REGISTRIES.items():
            registry = getattr(importlib.import_module(f'pcapkit.const.icmpv6.{name}'), klass)
            for value, member in members.items():
                with self.subTest(module=name, value=value):
                    self.assertEqual((registry.get(value).name, int(registry.get(value))), (member, value))
            for value in (-1, 256):
                with self.subTest(module=name, value=value), self.assertRaises(ValueError):
                    registry(value)

    def test_exports(self) -> None:
        import pcapkit.const.icmpv6 as const
        import pcapkit.vendor.icmpv6 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name, (klass, *_) in REGISTRIES.items():
            with self.subTest(module=name):
                self.assertIs(getattr(const, f'ICMPv6_{klass}'),
                              getattr(importlib.import_module(f'pcapkit.const.icmpv6.{name}'), klass))
                self.assertEqual(getattr(vendor, f'ICMPv6_{klass}').__name__, klass)


if __name__ == '__main__':
    unittest.main()
