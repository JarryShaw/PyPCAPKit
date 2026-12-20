# -*- coding: utf-8 -*-
"""The ICMP Code crawlers of types 0, 4 to 6, 8 to 10, 13 to 18, 40, 42 and 43 render the committed modules (#3755).

Each crawler is fed its registry as IANA serves it, split at its CRLF record
separators as :meth:`Vendor.request <pcapkit.vendor.default.Vendor.request>` splits
it, through :class:`~pcapkit.vendor.icmp.type.Type`'s pipeline. Nothing is fetched
or written.

"""
from __future__ import annotations

import importlib
import importlib.util
import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs, as
#: :mod:`tests.vendor.test_ipx_packet_unit` checks them.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: The one row IANA serves in the Code registry of each of types 0, 4, 8, 10 and 13 to 18,
#: crawled as served, so code 0 is the member its label names (ruling B on #3755).
NO_CODE = (('Codes,Description,Reference', '0,No Code,'), {0: 'No_Code', 1: 'Unassigned', 255: 'Unassigned'})

#: Module -> (class, the registry's CSV as IANA serves it, lines ended ``\r\n``, and
#: value -> member name).
REGISTRIES = {
    'redirect_code': ('RedirectCode', (
        'Codes,Description,Reference',
        '0,Redirect Datagram for the Network (or subnet),',
        '1,Redirect Datagram for the Host,',
        '2,Redirect Datagram for the Type of Service and Network,',
        '3,Redirect Datagram for the Type of Service and Host,',
    ), {0: 'Redirect_Datagram_for_the_Network', 3: 'Redirect_Datagram_for_the_Type_of_Service_and_Host',
        4: 'Unassigned'}),
    'alternate_host_address_code': ('AlternateHostAddressCode', (
        'Codes,Description,Reference',
        '0,Alternate Address for Host,',
    ), {0: 'Alternate_Address_for_Host', 1: 'Unassigned'}),
    'router_advertisement_code': ('RouterAdvertisementCode', (
        'Codes,Description,Reference',
        '0,Normal router advertisement,[RFC 3344]',
        '16,Does not route common traffic,[RFC 3344]',
    ), {0: 'Normal_router_advertisement', 1: 'Unassigned', 16: 'Does_not_route_common_traffic'}),
    'photuris_code': ('PhoturisCode', (
        'Codes,Description,Reference',
        '0,Bad SPI,',
        '1,Authentication Failed,',
        '2,Decompression Failed,',
        '3,Decryption Failed,',
        '4,Need Authentication,',
        '5,Need Authorization,',
    ), {0: 'Bad_SPI', 5: 'Need_Authorization', 6: 'Unassigned'}),
    'extended_echo_request_code': ('ExtendedEchoRequestCode', (
        'Codes,Description,Reference',
        '0,No Error,[RFC 8335]',
        '1-255,Unassigned,',
    ), {0: 'No_Error', 1: 'Unassigned', 255: 'Unassigned'}),
    'extended_echo_reply_code': ('ExtendedEchoReplyCode', (
        'Codes,Description,Reference',
        '0,No Error,[RFC 8335]',
        '1,Malformed Query,[RFC 8335]',
        '2,No Such Interface,[RFC 8335]',
        '3,No Such Table Entry,[RFC 8335]',
        '4,Multiple Interfaces Satisfy Query,[RFC 8335]',
        '5-255,Unassigned,',
    ), {0: 'No_Error', 4: 'Multiple_Interfaces_Satisfy_Query', 5: 'Unassigned', 255: 'Unassigned'}),
    'echo_reply_code': ('EchoReplyCode', *NO_CODE),
    'source_quench_code': ('SourceQuenchCode', *NO_CODE),
    'echo_code': ('EchoCode', *NO_CODE),
    'router_solicitation_code': ('RouterSolicitationCode', *NO_CODE),
    'timestamp_code': ('TimestampCode', *NO_CODE),
    'timestamp_reply_code': ('TimestampReplyCode', *NO_CODE),
    'information_request_code': ('InformationRequestCode', *NO_CODE),
    'information_reply_code': ('InformationReplyCode', *NO_CODE),
    'address_mask_request_code': ('AddressMaskRequestCode', *NO_CODE),
    'address_mask_reply_code': ('AddressMaskReplyCode', *NO_CODE),
}


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class ICMPCodeCrawlerTests(unittest.TestCase):
    """Each crawler against its registry and the committed module."""

    def test_each_registry_renders_the_committed_module(self) -> None:
        for name, (klass, rows, _) in REGISTRIES.items():
            with self.subTest(module=name):
                module, = import_from_checkout(self, f'pcapkit.vendor.icmp.{name}')
                vendor, lines = make_crawler(getattr(module, klass), ''.join(f'{row}\r\n' for row in rows))
                committed = (ROOT / 'pcapkit' / 'const' / 'icmp' / f'{name}.py').read_text(encoding='utf-8')
                self.assertEqual(normalize(vendor.context(lines)), committed)

    def test_the_values_resolve(self) -> None:
        for name, (klass, _, members) in REGISTRIES.items():
            registry = getattr(importlib.import_module(f'pcapkit.const.icmp.{name}'), klass)
            for value, member in members.items():
                with self.subTest(module=name, value=value):
                    self.assertEqual((registry.get(value).name, int(registry.get(value))), (member, value))
            for value in (-1, 256):
                with self.subTest(module=name, value=value), self.assertRaises(ValueError):
                    registry(value)

    def test_exports(self) -> None:
        import pcapkit.const.icmp as const
        import pcapkit.vendor.icmp as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name, (klass, *_) in REGISTRIES.items():
            with self.subTest(module=name):
                self.assertIs(getattr(const, f'ICMP_{klass}'),
                              getattr(importlib.import_module(f'pcapkit.const.icmp.{name}'), klass))
                self.assertEqual(getattr(vendor, f'ICMP_{klass}').__name__, klass)


if __name__ == '__main__':
    unittest.main()
