# -*- coding: utf-8 -*-
"""GitHub issue #3546: the crawlers of the network control protocols' option registries.

The fixtures are IANA's ``ppp-numbers-14.csv``, ``-13.csv``, ``-19.csv``, ``-16.csv``,
``-15.csv``, ``-8.csv``, ``-22.csv`` and ``-5.csv``, fed through the crawler's own
``request``, ``count`` and ``process`` with no network call; PPPMuxCP's crawler reads
RFC 3153's values, as IANA keeps no registry of them. Each crawler names type 0
Vendor-Specific, as RFC 2153 section 2.1 gives it every control protocol (#3760):
NBFCP's lists it as reserved, citing that RFC, TNCP's as Vendor Specific, and the
others list none. NBFCP's lists an unassigned range, and each of the others' crawlers
resolves every value it does not list as Unassigned.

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

#: ``ppp-numbers-16.csv``, PPP Bridging Configuration Option Types.
PPP_BCP = (
    'Type,Configuration Option,Reference\r\n'
    '1,Bridge-Identification,[RFC 3518]\r\n'
    '2,Line-Identification,[RFC 3518]\r\n'
    '3,MAC-Support,[RFC 3518]\r\n'
    '4,Tinygram-Compression,[RFC 3518]\r\n'
    '5,LAN-Identification (obsoleted),[RFC 3518]\r\n'
    '6,MAC-Address,[RFC 3518]\r\n'
    '7,Spanning-Tree-Protocol (old formatted),[RFC 3518]\r\n'
    '8,IEEE-802-Tagged-Frame,[RFC 3518]\r\n'
    '9,Management-Inline,[RFC 3518]\r\n'
    '10,Bridge-Control-Packet-Indicator,[RFC 3518]\r\n'
)

#: ``ppp-numbers-15.csv``, PPP Banyan Vines Configuration Option Types.
PPP_BVCP = (
    'Type,Configuration Option,Reference\r\n'
    '1,BV-NS-RTP-Link-Type,[RFC 1763]\r\n'
    '2,BV-FRP,[RFC 1763]\r\n'
    '3,BV-RTP,[RFC 1763]\r\n'
    '4,BV-Suppress-Broadcast,[RFC 1763]\r\n'
)

#: ``ppp-numbers-8.csv``, PPP SDCP Configuration Options.
PPP_SDCP = (
    'SDCP Option,Configuration Element,Reference\r\n'
    '1,Packet-Format,[RFC 1963]\r\n'
    '2,Header-Type,[RFC 1963]\r\n'
    '3,Length-Field-Present,[RFC 1963]\r\n'
    '4,Multi-Port,[RFC 1963]\r\n'
    '5,Transport-Mode,[RFC 1963]\r\n'
    '6,Maximum-Frame-Size,[RFC 1963]\r\n'
    '7,Allow-Odd-Frames,[RFC 1963]\r\n'
    '8,FCS-Type,[RFC 1963]\r\n'
    '9,Flow-Expiration-Time,[RFC 1963]\r\n'
)

#: ``ppp-numbers-22.csv``, NetBIOS Frames Control Protocol (NBFCP) Configuration Options.
PPP_NBFCP = (
    'Value,Option,Reference\r\n'
    '0,Reserved,[RFC 2153]\r\n'
    '1,Name-Projection,[RFC 2097]\r\n'
    '2,Peer-Information,[RFC 2097]\r\n'
    '3,Multicast-Filtering,[RFC 2097]\r\n'
    '4,IEEE-MAC-Address-Required,[RFC 2097]\r\n'
    '5-255,Unassigned,\r\n'
)

#: ``ppp-numbers-5.csv``, PPP TNCP Configuration Option Types.
PPP_TNCP = (
    'Type,Configuration Option,Reference\r\n'
    '0,Vendor Specific,[RFC 2153]\r\n'
)

#: The fallback of a crawler past every value it lists.
UNASSIGNED = "return cls._unregistered_member(value, 'Unassigned')"
#: The member each crawler adds for type 0, and its comment (#3760).
VENDOR_SPECIFIC = '#: Vendor-Specific [:rfc:`2153#section-2.1`]\n    Vendor_Specific = 0'


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class PPPNetworkControlCrawlerTests(unittest.TestCase):
    """The rendered members and the fallback, line by line."""

    @staticmethod
    def _process(cls: 'Any', *args: 'Any') -> 'tuple[list[str], list[str]]':
        """``process`` as ``__init__`` would run it, without the fetch and the write."""
        vendor = cls.__new__(cls)
        vendor.NAME = cls.__name__
        vendor.DOCS = cls.__doc__
        lines = vendor.request(*args)
        vendor.record = vendor.count(lines)
        return vendor.process(lines)

    @staticmethod
    def _members(enum: 'list[str]') -> 'list[str]':
        """The ``name = value`` line of each member."""
        return [entry.split('\n    ')[-1] for entry in enum]

    def test_unlisted_values_are_unassigned(self) -> None:
        from pcapkit.vendor.ppp.atcp_option import ATCPOption
        from pcapkit.vendor.ppp.bcp_option import BCPOption
        from pcapkit.vendor.ppp.bvcp_option import BVCPOption
        from pcapkit.vendor.ppp.ipxcp_option import IPXCPOption
        from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption
        from pcapkit.vendor.ppp.sdcp_option import SDCPOption

        cases = (
            (OSINLCPOption, PPP_OSINLCP, ['Align_NPDU = 1']),
            (ATCPOption, PPP_ATCP, ['AppleTalk_Address = 1', 'Routing_Protocol = 2', 'Suppress_Broadcasts = 3',
                                    'AT_Compression_Protocol = 4', 'Reserved_5 = 5', 'Server_information = 6',
                                    'Zone_information = 7', 'Default_Router_Address = 8']),
            (IPXCPOption, PPP_IPXCP, ['IPX_Network_Number = 1', 'IPX_Node_Number = 2',
                                      'IPX_Compression_Protocol = 3', 'IPX_Routing_Protocol = 4',
                                      'IPX_Router_Name = 5', 'IPX_Configuration_Complete = 6']),
            (BCPOption, PPP_BCP, ['Bridge_Identification = 1', 'Line_Identification = 2', 'MAC_Support = 3',
                                  'Tinygram_Compression = 4', 'LAN_Identification = 5', 'MAC_Address = 6',
                                  'Spanning_Tree_Protocol = 7', 'IEEE_802_Tagged_Frame = 8',
                                  'Management_Inline = 9', 'Bridge_Control_Packet_Indicator = 10']),
            (BVCPOption, PPP_BVCP, ['BV_NS_RTP_Link_Type = 1', 'BV_FRP = 2', 'BV_RTP = 3',
                                    'BV_Suppress_Broadcast = 4']),
            (SDCPOption, PPP_SDCP, ['Packet_Format = 1', 'Header_Type = 2', 'Length_Field_Present = 3',
                                    'Multi_Port = 4', 'Transport_Mode = 5', 'Maximum_Frame_Size = 6',
                                    'Allow_Odd_Frames = 7', 'FCS_Type = 8', 'Flow_Expiration_Time = 9']),
        )
        for cls, data, members in cases:
            with self.subTest(crawler=cls.__name__):
                enum, miss = self._process(cls, data)
                self.assertEqual(enum[0], VENDOR_SPECIFIC)
                self.assertEqual(self._members(enum[1:]), members)
                self.assertEqual(miss, [UNASSIGNED])
        enum, _ = self._process(ATCPOption, PPP_ATCP)
        self.assertEqual(enum[1].split('\n')[0], '#: AppleTalk-Address [:rfc:`1378`]')
        # NOTE: The name drops IANA's parenthesised note, which the comment keeps.
        enum, _ = self._process(BCPOption, PPP_BCP)
        self.assertEqual(enum[5].split('\n')[0], '#: LAN-Identification (obsoleted) [:rfc:`3518`]')

    def test_nbfcp_names_its_reserved_type_0_vendor_specific(self) -> None:
        """NBFCP's registry reserves type 0 citing RFC 2153, whose Vendor-Specific option it is, and lists a range."""
        from pcapkit.vendor.ppp.nbfcp_option import NBFCPOption

        enum, miss = self._process(NBFCPOption, PPP_NBFCP)
        self.assertEqual(enum[0], VENDOR_SPECIFIC)
        self.assertEqual(self._members(enum[1:]), ['Name_Projection = 1', 'Peer_Information = 2',
                                                   'Multicast_Filtering = 3', 'IEEE_MAC_Address_Required = 4'])
        self.assertEqual(miss, ['if 5 <= value <= 255:', '    #: Unassigned', f'    {UNASSIGNED}'])
        self.assertEqual(NBFCPOption.__new__(NBFCPOption).request(None), [])

    def test_tncp_lists_type_0_alone(self) -> None:
        """TNCP's registry lists Vendor Specific alone, and every other type is Unassigned (RFC 6361 section 5)."""
        from pcapkit.vendor.ppp.tncp_option import TNCPOption

        enum, miss = self._process(TNCPOption, PPP_TNCP)
        self.assertEqual(enum, ['#: Vendor Specific [:rfc:`2153`]\n    Vendor_Specific = 0'])
        self.assertEqual(miss, [UNASSIGNED])

    def test_pppmuxcp_values_follow_rfc_3153(self) -> None:
        """RFC 3153 section 2 defines Default PID alone, and type 0 is Vendor-Specific."""
        from pcapkit.vendor.ppp.pppmuxcp_option import PPPMuxCPOption

        enum, miss = self._process(PPPMuxCPOption)
        self.assertEqual(enum[0], VENDOR_SPECIFIC)
        self.assertEqual(self._members(enum), ['Vendor_Specific = 0', 'Default_PID = 1'])
        self.assertEqual(enum[1].split('\n')[0], '#: Default PID [:rfc:`3153#section-2`]')
        self.assertEqual(miss, ['#: Unassigned [:rfc:`3153`]', UNASSIGNED])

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
