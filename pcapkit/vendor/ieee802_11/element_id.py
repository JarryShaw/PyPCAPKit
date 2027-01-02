# -*- coding: utf-8 -*-
"""IEEE 802.11 Element IDs
=============================

.. module:: pcapkit.vendor.ieee802_11.element_id

This module contains the vendor crawler for **IEEE 802.11 Element IDs**,
which is automatically generating :class:`pcapkit.const.ieee802_11.element_id.ElementID`.

The crawler reads :data:`DATA` rather than a URL, for the reason
:mod:`pcapkit.vendor.ieee802_11` gives. Each row of :data:`DATA` is one of the
*ElementIDs* sheet of the IEEE 802.11 ANA database, which tabulates the values of
:ieee:`802.11-2020` Table 9-92 and of the allocations made since.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ElementID']

#: Element ID values, from the *ElementIDs* sheet of the IEEE 802.11 ANA database.
#:
#: Maps a value to its *Name*, trailing spaces dropped. A row of status *Reserved
#: (was allocated)* or *Reserved (for escape)* is a ``Reserved`` member, which
#: :meth:`~Vendor.rename` suffixes with its value, as it does 180, named *Reserved
#: (for use in ISO/IEC 20011)*. A row of status *Available* is left out, so
#: ``_missing_`` resolves it to ``Unassigned``, but for Challenge Text, 16, which
#: :ieee:`802.11-2020` Table 9-92 still allocates and Shared Key authentication
#: carries. Where the sheet keeps a working name for an element, or misspells
#: one, and Wireshark's ``ie_tag_num_vals`` and the Linux kernel's
#: ``enum ieee80211_eid`` both give its published name, in their own wording,
#: the entry takes the published name, as does 184, the Intra-Access Category
#: Priority element of IEEE Std 802.11aa, which Linux names as the sheet does;
#: a comment keeps the sheet's. Any other name stays the sheet's: one that
#: differs from theirs in wording alone, as those of 57 and 75, named for the
#: Resource Information Container the two abbreviate RIC, and Extended
#: Capability, 127, a singular; and one that Wireshark alone renames, as
#: Supported Regulatory Classes, 59, which Linux keeps, and Short Probe Response
#: Option, 229, which it does not name.
DATA = {
    0: 'SSID',
    1: 'Supported Rates',
    2: 'Reserved',
    3: 'DS Parameter Set',
    4: 'CF Parameter Set',
    5: 'TIM',
    6: 'IBSS Parameter Set',
    7: 'Country',
    8: 'Reserved',
    9: 'Reserved',
    10: 'Request',
    11: 'QBSS Load',
    12: 'EDCA Parameter Set',
    13: 'Traffic Specification',
    14: 'Traffic Classification',
    15: 'Schedule',
    16: 'Challenge Text',  # ANA: Available (was Challenge Text)
    32: 'Power Constraint',
    33: 'Power Capability',
    34: 'TPC Request',
    35: 'TPC Report',
    36: 'Supported Channels',
    37: 'Channel Switch Announcement',
    38: 'Measurement Request',
    39: 'Measurement Report',
    40: 'Quiet',
    41: 'IBSS DFS',
    42: 'ERP',  # ANA: NonERP Indication
    43: 'TS Delay',
    44: 'TCLAS Processing',
    45: 'HT Capabilities',
    46: 'QoS Capabilities',
    47: 'Broadcom Proprietary',
    48: 'Robust Security Network',
    49: '802.15 Coexistence',
    50: 'Extended supported rates',
    51: 'AP Channel Report',
    52: 'Neighbor Report',
    53: 'RCPI',
    54: 'Mobility domain',
    55: 'Fast BSS Transition Information',
    56: 'Timeout Interval',
    57: 'Resource Information Container',
    58: 'DSE registered location',
    59: 'Supported Regulatory Classes',
    60: 'Extended Channel Switch Announcement',
    61: 'HT Operation',  # ANA: Additional HT Information
    62: 'Secondary Channel Offset',  # ANA: HT Extension Channel
    63: 'BSS Average Access Delay',  # ANA: BSS Avereage Access Delay
    64: 'Antenna Information',
    65: 'RSNI',
    66: 'Measurement Pilot Transmission Information',
    67: 'BSS Available Admission Capacity',
    68: 'BSS AC Access Delay',
    69: 'Time Advertisement',
    70: 'RM Enabled Capabilities',  # ANA: RRM Capability Enabled Bitmask
    71: 'Multiple BSSID',
    72: '20/40 BSS Coexistence',
    73: '20/40 BSS Intolerant Channel',
    74: 'Overlapping BSS Scan Parameters',
    75: 'Resource Information Container Descriptor',
    76: 'Management MIC information element',
    77: 'Reserved',
    78: 'Event Request',
    79: 'Event Report',
    80: 'Diagnostic Request',
    81: 'Diagnostic Report',
    82: 'Location Parameters',
    83: 'Non-transmitted BSSID Capability',
    84: 'SSID List',
    85: 'Multiple BSSID-Index',
    86: 'FMS Descriptor',
    87: 'FMS Request',
    88: 'FMS Response',
    89: 'QoS Traffic Capability',
    90: 'BSS Max Idle Period',
    91: 'TFS Request',
    92: 'TFS Response',
    93: 'WNM-Sleep Mode',
    94: 'TIM Broadcast Request',
    95: 'TIM Broadcast Response',
    96: 'Collocated Interference Report',
    97: 'Channel Usage',
    98: 'Time Zone',
    99: 'DMS Request',
    100: 'DMS Response',
    101: 'Link Identifier',
    102: 'Wakeup Schedule',
    103: 'Reserved',
    104: 'Channel Switch Timing',
    105: 'PTI Control',
    106: 'PU Buffer Status',
    107: 'Interworking',
    108: 'Advertisement Protocol',
    109: 'Expedited bandwidth request',
    110: 'QoS Map Set',
    111: 'Roaming Consortium',
    112: 'Emergency Alert',
    113: 'Mesh Configuration',
    114: 'Mesh ID',
    115: 'Mesh Link Metric Report',
    116: 'Congestion Notification',
    117: 'Mesh Peering Management',
    118: 'Mesh Channel Switch Parameters',
    119: 'Mesh Awake Window',
    120: 'Beacon Timing',
    121: 'MCCAOP Setup Request',
    122: 'MCCAOP Setup Reply',
    123: 'MCCAOP Advertisement',
    124: 'MCCAOP Teardown',
    125: 'Gate Announcement (GANN)',
    126: 'Root Announcement (RANN)',
    127: 'Extended Capability',
    128: 'Agere proprietary',
    129: 'Agere proprietary',
    130: 'Path Request (PREQ)',
    131: 'Path Reply (PREP)',
    132: 'Path Error (PERR)',
    133: 'Cisco proprietary',
    134: 'Cisco proprietary',
    135: 'Cisco proprietary',
    136: 'Cisco proprietary',
    137: 'Proxy Update (PXU)',
    138: 'Proxy Update Confirmation (PXUC)',
    139: 'Authenticated Mesh Peering Exchange',
    140: 'MIC',
    141: 'Destination URI',
    142: 'U-APSD Coexistence',
    143: 'DMG Wakeup Schedule',
    144: 'Extended Schedule',
    145: 'STA Availability',
    146: 'DMG TSPEC',
    147: 'Next DMG AT',
    148: 'DMG Capabilities',
    149: 'Cisco proprietary',
    150: 'Cisco proprietary',
    151: 'DMG Operation',
    152: 'DMG BSS Parameter Change',
    153: 'DMG Beam refinement',
    154: 'Channel measurement feedback',
    155: 'Cisco proprietary',
    156: 'Cisco proprietary',
    157: 'Awake Window',
    158: 'Multi-band',
    159: 'ADDBA extension',
    160: 'NextPCP List',
    161: 'PCP Handover',
    162: 'DMG Link Margin',
    163: 'Switching Stream',
    164: 'Session Transition',
    165: 'Dynamic Tone Pairing Report',
    166: 'Cluster report',
    167: 'Relay capabilities',
    168: 'Relay transfer parameter set',
    169: 'BeamLink Maintenance',
    170: 'Multiple MAC Sublayers',
    171: 'U-PID',
    172: 'DMG Link Adaptation Acknowledgement',
    173: 'Symbol proprietary',
    174: 'MCCAOP Advertisement Overview',
    175: 'Quiet Period Request',
    176: 'Symbol proprietary',
    177: 'Quiet Period Response',
    178: 'Symbol proprietary',
    179: 'Symbol proprietary',
    180: 'Reserved (for use in ISO/IEC 20011)',
    181: 'QMF Policy',
    182: 'ECPAC Policy',
    183: 'Cluster Time Offset',
    184: 'Intra-Access Category Priority',  # ANA: Inter-Access Category Priority
    185: 'SCS Descriptor',
    186: 'QLoad Report',
    187: 'HCCA TXOP Update Count',
    188: 'Higher Layer Stream ID',
    189: 'GCR Group Address',
    190: 'Antenna Sector ID Pattern',
    191: 'VHT Capabilities',
    192: 'VHT Operation',
    193: 'Extended BSS Load',
    194: 'Wide Bandwidth Channel Switch',
    195: 'Transmit Power Envelope',  # ANA: VHT Transmit Power Envelope
    196: 'Channel Switch Wrapper',
    197: 'AID',
    198: 'Quiet Channel',
    199: 'Operating Mode Notification',
    200: 'UPSIM',
    201: 'ReducedNeighborReport',
    202: 'TVHTOperation',
    203: 'Reserved',
    204: 'Device Location Information',
    205: 'White Space Map',
    206: 'Fine Timing Measurement Parameters',
    207: 'S1G Open-Loop Link Margin Index',
    208: 'RPS',
    209: 'Page Slice',
    210: 'AID Request',
    211: 'AID Response',
    212: 'S1G Sector Operation',
    213: 'S1G Beacon Compatibility',
    214: 'Short Beacon Interval',
    215: 'Change Sequence',
    216: 'TWT',
    217: 'S1G Capabilities',
    219: 'Philips proprietary',
    220: 'Subchannel Selective Transmission',
    221: 'Vendor specific',
    222: 'Authentication Control',
    223: 'TSF Timer Accuracy',
    224: 'Relay',
    225: 'Reachable Address',
    226: 'Relay Discovery',
    227: 'Extended Length',
    228: 'AID Announcement',
    229: 'Short Probe Response Option',
    230: 'Activity Specification',
    231: 'Sectorized Group ID List',
    232: 'S1G Operation',
    233: 'Header Compression',
    234: 'SST Operation',
    235: 'MAD',
    236: 'Relay Activation',
    237: 'CAG Number',
    238: 'FILS Public Key',
    239: 'AP-CSN',
    240: 'FILS Indication',
    241: 'Differentiated Initial Link Setup',
    242: 'Fragment',
    243: 'Reserved',
    244: 'RSN Extension',
    253: 'Reserved',
    254: 'Reserved',
    255: 'Element ID Extension 1',
}  # type: dict[int, str]


class ElementID(Vendor):
    """IEEE 802.11 Element IDs [:ieee:`802.11-2020`, Table 9-92]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, str]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ieee802_11.element_id.DATA`).

        """
        return DATA

    def count(self, data: dict[int, str]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name in data.values())

    def process(self, data: dict[int, str]) -> tuple[list[str], list[str]]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields.

        """
        enum = []  # type: list[str]
        miss = [
            "return cls._unregistered_member(value, 'Unassigned')",
        ]

        for code, name in data.items():
            pval = str(code)
            renm = self.rename(name, pval)

            enum.append(f'#: {self.wrap_comment(name)}\n    {renm} = {pval}')
        return enum, miss


if __name__ == '__main__':
    ElementID()
