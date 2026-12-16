# -*- coding: utf-8 -*-
"""GitHub issue #3546: the crawlers of the OSINLCP, ATCP and IPXCP option registries.

The fixtures are IANA's ``ppp-numbers-14.csv``, ``-13.csv`` and ``-19.csv``, fed
through the crawler's own ``request``, ``count`` and ``process`` with no network
call. None of the three lists an unassigned range, so each crawler resolves every
value it does not list as Unassigned. Nor does any list type 0, which each crawler
names Vendor-Specific, as RFC 2153 section 2.1 gives it every control protocol (#3760).

"""
from __future__ import annotations

import importlib.util
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): renders constant modules from recorded data, which the vendor
#: scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: ``ppp-numbers-14.csv``, PPP OSINLCP Configuration Option Types.
PPP_OSINLCP = (
    'Type,Configuration Option,Reference\r\n'
    '1,Align-NPDU,[RFC 1377]\r\n'
)

#: ``ppp-numbers-13.csv``, PPP ATCP Configuration Option Types.
PPP_ATCP = (
    'Type,Configuration Option,Reference\r\n'
    '1,AppleTalk-Address,[RFC 1378]\r\n'
    '2,Routing-Protocol,[RFC 1378]\r\n'
    '3,Suppress-Broadcasts,[RFC 1378]\r\n'
    '4,AT-Compression-Protocol,[RFC 1378]\r\n'
    '5,Reserved,[RFC 1378]\r\n'
    '6,Server-information,[RFC 1378]\r\n'
    '7,Zone-information,[RFC 1378]\r\n'
    '8,Default-Router-Address,[RFC 1378]\r\n'
)

#: ``ppp-numbers-19.csv``, PPP (IPXCP) Configuration Options.
PPP_IPXCP = (
    'Option,Description,Reference\r\n'
    '1,IPX-Network-Number,[RFC 1552]\r\n'
    '2,IPX-Node-Number,[RFC 1552]\r\n'
    '3,IPX-Compression-Protocol,[RFC 1552]\r\n'
    '4,IPX-Routing-Protocol,[RFC 1552]\r\n'
    '5,IPX-Router-Name,[RFC 1552]\r\n'
    '6,IPX-Configuration-Complete,[RFC 1552]\r\n'
)

#: The fallback of a crawler past every value it lists.
UNASSIGNED = "return cls._unregistered_member(value, 'Unassigned')"
#: The member each crawler adds for type 0, and its comment (#3760).
VENDOR_SPECIFIC = '#: Vendor-Specific [:rfc:`2153#section-2.1`]\n    Vendor_Specific = 0'


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class PPPNetworkControlCrawlerTests(unittest.TestCase):
    """The rendered members and the fallback, line by line."""

    @staticmethod
    def _process(cls: 'Any', data: 'str') -> 'tuple[list[str], list[str]]':
        """``process`` as ``__init__`` would run it, without the fetch and the write."""
        vendor = cls.__new__(cls)
        vendor.NAME = cls.__name__
        vendor.DOCS = cls.__doc__
        lines = vendor.request(data)
        vendor.record = vendor.count(lines)
        return vendor.process(lines)

    @staticmethod
    def _members(enum: 'list[str]') -> 'list[str]':
        """The ``name = value`` line of each member."""
        return [entry.split('\n    ')[-1] for entry in enum]

    def test_unlisted_values_are_unassigned(self) -> None:
        from pcapkit.vendor.ppp.atcp_option import ATCPOption
        from pcapkit.vendor.ppp.ipxcp_option import IPXCPOption
        from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

        cases = (
            (OSINLCPOption, PPP_OSINLCP, ['Align_NPDU = 1']),
            (ATCPOption, PPP_ATCP, ['AppleTalk_Address = 1', 'Routing_Protocol = 2', 'Suppress_Broadcasts = 3',
                                    'AT_Compression_Protocol = 4', 'Reserved_5 = 5', 'Server_information = 6',
                                    'Zone_information = 7', 'Default_Router_Address = 8']),
            (IPXCPOption, PPP_IPXCP, ['IPX_Network_Number = 1', 'IPX_Node_Number = 2',
                                      'IPX_Compression_Protocol = 3', 'IPX_Routing_Protocol = 4',
                                      'IPX_Router_Name = 5', 'IPX_Configuration_Complete = 6']),
        )
        for cls, data, members in cases:
            with self.subTest(crawler=cls.__name__):
                enum, miss = self._process(cls, data)
                self.assertEqual(enum[0], VENDOR_SPECIFIC)
                self.assertEqual(self._members(enum[1:]), members)
                self.assertEqual(miss, [UNASSIGNED])
        enum, _ = self._process(ATCPOption, PPP_ATCP)
        self.assertEqual(enum[1].split('\n')[0], '#: AppleTalk-Address [:rfc:`1378`]')

    def test_a_listed_type_0_is_kept(self) -> None:
        """The Vendor-Specific row is added only where the registry lists no type 0."""
        from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

        data = PPP_OSINLCP.replace('\r\n', '\r\n0,Vendor-Specific,[RFC 2153]\r\n', 1)
        enum, _ = self._process(OSINLCPOption, data)
        self.assertEqual(enum, ['#: Vendor-Specific [:rfc:`2153`]\n    Vendor_Specific = 0',
                                '#: Align-NPDU [:rfc:`1377`]\n    Align_NPDU = 1'])
        # NOTE: No text is no data, and gains no row.
        self.assertEqual(OSINLCPOption.__new__(OSINLCPOption).request(None), [])

    def test_a_listed_range_keeps_its_own_fallback(self) -> None:
        """The catch-all is added only where the registry lists no unassigned range."""
        from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

        _, miss = self._process(OSINLCPOption, PPP_OSINLCP + '2-255,Unassigned,\r\n')
        self.assertEqual(miss, ['if 2 <= value <= 255:', '    #: Unassigned', f'    {UNASSIGNED}'])


if __name__ == '__main__':
    unittest.main()
