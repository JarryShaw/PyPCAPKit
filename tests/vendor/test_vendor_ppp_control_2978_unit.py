# -*- coding: utf-8 -*-
"""GitHub issue #2978: the crawlers of the PPP control protocols' registries.

The Code, ECP option and CCP option fixtures are excerpts of IANA's
``ppp-numbers-3.csv``, ``-6.csv`` and ``-7.csv``, fed through the crawler's own
``request``, ``count`` and ``process`` with no network call. IANA keeps no
registry of BACP's and BAP's values, so their crawlers read :rfc:`2125` from a
table of their own.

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

#: An excerpt of ``ppp-numbers-3.csv``, PPP LCP and IPCP Codes, to its last row.
PPP_CODE = (
    'Code,Packet Type,Reference,Note\r\n'
    '0,Vendor Specific,[RFC 2153],\r\n'
    '1,Configure-Request,[RFC 1661],\r\n'
    '8,Protocol-Reject,[RFC 1661],LCP Only\r\n'
    '14,Reset-Request,[RFC 1962],CCP Only\r\n'
    '15,Reset-Reply,[RFC 1962],CCP Only\r\n'
)

#: ``ppp-numbers-6.csv``, PPP ECP Configuration Option Types.
PPP_ECP = (
    'ECP Option,Configuration Type,Reference\r\n'
    '0,OUI,[RFC 1968]\r\n'
    '1,Deprecated (DESE),[Karl_Fox]\r\n'
    '2,3DESE,[RFC 2420]\r\n'
    '3,DESE-bis,[RFC 2419]\r\n'
    '4-255,Unassigned,\r\n'
)

#: An excerpt of ``ppp-numbers-7.csv``, PPP CCP Configuration Option Types.
PPP_CCP = (
    'CCP Option,Configuration Type,Reference\r\n'
    '0,OUI,[RFC 1962]\r\n'
    '4-15,Unassigned,\r\n'
    '22,Unassigned,\r\n'
    '24,MVRCA (Magnalink),[RFC 1975]\r\n'
    '26,Deflate,[RFC 1979]\r\n'
    '28-254,Unassigned,\r\n'
    '255,Reserved,[RFC 1962]\r\n'
)

#: The fallback of a crawler past every value it lists.
UNASSIGNED = "return cls._unregistered_member(value, 'Unassigned')"


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class PPPControlCrawlerTests(unittest.TestCase):
    """The rendered members and ranges, line by line."""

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

    def test_codes_past_the_registry_are_unassigned(self) -> None:
        """IANA lists Codes to 15; the crawler resolves the rest of the octet as Unassigned."""
        from pcapkit.vendor.ppp.code import Code

        enum, miss = self._process(Code, PPP_CODE)
        self.assertEqual(self._members(enum), [
            'Vendor_Specific = 0', 'Configure_Request = 1', 'Protocol_Reject = 8',
            'Reset_Request = 14', 'Reset_Reply = 15',
        ])
        self.assertEqual(enum[0].split('\n')[0], '#: Vendor Specific [:rfc:`2153`]')
        self.assertEqual(miss, ['if 16 <= value <= 255:', '    #: Unassigned', f'    {UNASSIGNED}'])

    def test_ecp_and_ccp_options(self) -> None:
        from pcapkit.vendor.ppp.ccp_option import CCPOption
        from pcapkit.vendor.ppp.ecp_option import ECPOption

        enum, miss = self._process(ECPOption, PPP_ECP)
        self.assertEqual(self._members(enum),
                         ['OUI = 0', 'Deprecated = 1', 'ECPOption_3DESE = 2', 'DESE_bis = 3'])
        self.assertEqual(enum[1].split('\n')[0], '#: Deprecated (DESE) [Karl Fox]')
        self.assertEqual(miss, ['if 4 <= value <= 255:', '    #: Unassigned', f'    {UNASSIGNED}'])

        enum, miss = self._process(CCPOption, PPP_CCP)
        self.assertEqual(self._members(enum),
                         ['OUI = 0', 'Unassigned_22 = 22', 'MVRCA = 24', 'Deflate = 26', 'Reserved_255 = 255'])
        self.assertEqual(miss[0::3], ['if 4 <= value <= 15:', 'if 28 <= value <= 254:'])

    def test_bacp_and_bap_values_follow_rfc_2125(self) -> None:
        from pcapkit.vendor.ppp.bacp_option import BACPOption
        from pcapkit.vendor.ppp.bap_option import BAPOption
        from pcapkit.vendor.ppp.bap_response_code import BAPResponseCode
        from pcapkit.vendor.ppp.bap_type import BAPType

        cases = (
            (BACPOption, ['Vendor_Specific = 0', 'Favored_Peer = 1']),
            (BAPType, ['Call_Request = 1', 'Call_Response = 2', 'Callback_Request = 3',
                       'Callback_Response = 4', 'Link_Drop_Query_Request = 5',
                       'Link_Drop_Query_Response = 6', 'Call_Status_Indication = 7',
                       'Call_Status_Response = 8']),
            (BAPResponseCode, ['Request_Ack = 0', 'Request_Nak = 1', 'Request_Rej = 2',
                               'Request_Full_Nak = 3']),
            (BAPOption, ['Link_Type = 1', 'Phone_Delta = 2', 'No_Phone_Number_Needed = 3', 'Reason = 4',
                         'Link_Discriminator = 5', 'Call_Status = 6']),
        )
        for cls, members in cases:
            with self.subTest(crawler=cls.__name__):
                enum, miss = self._process(cls)
                self.assertEqual(self._members(enum), members)
                self.assertEqual(miss, ['#: Unassigned [:rfc:`2125`]', UNASSIGNED])
        enum, _ = self._process(BAPType)
        self.assertEqual(enum[0].split('\n')[0], '#: Call-Request [:rfc:`2125#section-5.5.1`]')


if __name__ == '__main__':
    unittest.main()
