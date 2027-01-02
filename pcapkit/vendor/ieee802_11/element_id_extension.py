# -*- coding: utf-8 -*-
"""IEEE 802.11 Element ID Extensions
=======================================

.. module:: pcapkit.vendor.ieee802_11.element_id_extension

This module contains the vendor crawler for **IEEE 802.11 Element ID Extensions**,
which is automatically generating :class:`pcapkit.const.ieee802_11.element_id_extension.ElementIDExtension`.

The crawler reads :data:`DATA` rather than a URL, for the reason
:mod:`pcapkit.vendor.ieee802_11` gives. Each row of :data:`DATA` is one of the
*Element ID Extension 1* sheet of the IEEE 802.11 ANA database: the Element ID
Extension values that follow Element ID 255, the *Element ID Extension 1* member
of :class:`~pcapkit.const.ieee802_11.element_id.ElementID`, in an element
(:ieee:`802.11-2020`, Table 9-92).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ElementIDExtension']

#: Element ID Extension values, from the *Element ID Extension 1* sheet of the
#: IEEE 802.11 ANA database.
#:
#: Maps a value to its *Name*, trailing spaces dropped. A row of status *Reserved
#: (was allocated)* or *Reserved (for escape)* is a ``Reserved`` member, which
#: :meth:`~Vendor.rename` suffixes with its value. A row of status *Available* is
#: left out, so ``_missing_`` resolves it to ``Unassigned``. Where the sheet keeps
#: a working name that the published amendment replaced, and Wireshark's
#: ``tag_num_vals_eid_ext`` and the Linux kernel's ``enum ieee80211_eid_ext`` both
#: give the published one, the entry takes the published name; a comment keeps
#: the sheet's.
DATA = {
    1: 'Association Delay Info',
    2: 'FILS Request Parameters',
    3: 'FILS Key Confirmation',
    4: 'FILS Session',
    5: 'FILS HLP Container',
    6: 'FILS IP Address Assignment',
    7: 'Key Delivery',
    8: 'FILS Wrapped Data',
    9: 'FTM Synchronization Info',
    10: 'Extended Request',
    11: 'Estimated Service Parameters',
    12: 'FILS Public Key',
    13: 'Nonce',
    14: 'Future Channel Guidance',
    15: 'Service Hint',
    16: 'Service Hash',
    17: 'CDMG Capabilities',
    18: 'Dynamic Bandwidth Control',
    19: 'CDMG Extended Schedule',
    20: 'SSW Report',
    21: 'Cluster Probe',
    22: 'Extended Cluster Report',
    23: 'Cluster Switch Announcement',
    24: 'Enhanced Beam Tracking',
    25: 'SPSH Report',
    26: 'Clustering Interference Assessment',
    27: '45MG Capabilities',
    28: '45MG Operation',
    29: 'Operating Mode Notification',
    30: '45MG Link Margin',
    31: '45MG Link Adaptation Acknowledgment',
    32: 'Diffie-Hellman Parameter',
    33: 'Password identifier',
    34: 'GLK-GCR Parameter Set',
    35: 'HE Capabilities',
    36: 'HE Operation',
    37: 'UORA Parameter Set',
    38: 'MU EDCA Parameter Set',
    39: 'Spatial Reuse Parameter Set',
    40: 'GAS Extensions',
    41: 'NDP Feedback Report Parameter Set',
    42: 'BSS Color Change Announcement',
    43: 'Quiet Time Period Setup',
    44: 'Vendor Specific Request',
    45: 'ESS Report',
    46: 'OPS',
    47: 'HE BSS Load',
    48: 'WUR Capabilities',
    49: 'WUR Operation',
    50: 'WUR Mode',
    51: 'WUR Discovery',
    52: 'Max Channel Switch Time',
    53: 'Estimated Service Parameters Outbound',
    54: 'Operating Channel Information',
    55: 'Multiple BSSID Configuration',  # ANA: Active BSSID Count
    56: 'Non-Inheritance',
    57: 'Known BSSID',
    58: 'Short SSID List',
    59: 'HE 6 GHz Band Capabilities',
    60: 'UL MU Power Capabilities',
    61: 'EDMG Capabilities',
    62: 'EDMG Operation',
    63: 'EDMG Extended Schedule',
    64: 'EDMG Channel Measurement Feedback',
    65: 'EDMG Group ID Set',
    66: 'EDMG BRP Request',
    67: 'EDMG Training Field Schedule',
    68: 'EDMG Partial Sector Level Sweep',
    69: 'MIMO Setup Control',
    70: 'MIMO Poll Control',
    71: 'MIMO Feedback Control',
    72: 'MIMO Selection Control',
    73: 'EDMG Flow Control Extension Configuration',
    74: 'QoS Triggered Unscheduled',
    75: 'Unsolicited Block Ack Extension',
    76: 'SAR Configuration',
    77: 'TDD Slot Structure',
    78: 'TDD Slot Schedule',
    79: 'TDD Route',
    80: 'Digital BF Feedback',
    81: 'TDD Bandwidth Request',
    82: 'TDD Synchronization',
    83: 'EDMG Wide Bandwidth Channel Switch',
    84: 'DMG Discovery Assistance',
    85: 'Extended Link Measurement',
    86: 'DMG STA Transceiver Parameters',
    87: 'WUR Protection',
    88: 'Mirrored SCS',
    89: 'TCLAS Mask element',
    90: 'Supplemental Class 2 Capabilities',
    91: 'OCT Source',
    92: 'Rejected Groups',
    93: 'Anti-Clogging Token Container',
    94: 'Secure LTF Parameters',
    95: 'ISTA Passive TB Ranging Measurement Report',
    96: 'RSTA Passive TB Ranging Measurement Report',
    97: 'Passive TB Ranging LCI Table element',
    98: 'ISTA Availability Window',
    99: 'RSTA Availability Window',
    100: 'PASN Parameters',
    101: 'Ranging Parameters',
    102: 'Direction Measurement Results',
    103: 'Multiple AOD Feedback',
    104: 'Multiple Best AWV ID',
    105: 'LOS Likelihood',
    106: 'EHT Operation',
    107: 'Multi-Link',
    108: 'EHT Capabilities',
    109: 'TID-To-Link Mapping',
    110: 'Multi-Link Traffic',
    111: 'EBCS Parameters',
    112: 'EBCS TIM',
    113: 'QoS Characteristics',
    114: 'AKM Suite Selector element',
    115: 'DMG OCB',
    116: 'Originator Preferred MCS',
    117: 'Sensing Measurement Parameters',
    118: 'Sensing',
    119: 'SBP Parameters',
    120: 'DMG Sensing Capabilities',
    121: 'DMG Sensing Beam Descriptor',
    122: 'DMG Sensing Short Capabilities',
    123: 'DMG Sensing Measurement Setup',
    124: 'DMG Sensing Image Range Axis LUT',
    125: 'DMG Sensing Image Doppler Axis LUT',
    126: 'DMG Sensing Report Control',
    127: 'DMG Sensing Report',
    128: 'BRP Sensing',
    129: 'DMG Passive Sensing Beacon',
    130: 'DMG Beacon Sector Descriptor',
    131: 'DMG Sensing Measurement Exchange Duration',
    132: 'DMG SBP Parameters',
    133: 'MLO Link Information',
    134: 'AID Bitmap',
    135: 'Bandwidth Indication',
    136: 'Known STA Identification',
    137: 'Non-AP STA Regulatory Connectivity',
    138: 'Device ID',
    139: 'IRM',
    140: 'PASN Encrypted Data',
    141: 'TWT Information Extension',
    142: 'TWT Constraint Parameters',
    143: 'Tunneled PASN',
    144: 'PASN ID',
    145: 'Measurement ID',
    146: 'DS MAC Address',
    147: 'EPP',
    148: 'OTA MAC Collision Warning',
    149: 'AID List',
    150: 'CIP Capabilities',
    151: 'UHR Operation',
    152: 'UHR Capabilities',
    153: 'MAPC',
    154: 'SMD Information',
    155: 'SMD BSS Transition Parameters',
    156: 'Extended Channel Usage',
    157: 'UHR Mode Change',
    158: 'UHR Parameters',
    159: 'Tx Power Indication',
    160: 'NAI Realms Hint',
    161: 'Supported Groups',
    162: 'Security Profile',
    163: 'EPP Group Parameters Update',
    164: 'PoW element',
    165: 'Reserved',
    166: '6 GHz Extended Regulatory Info',
    167: 'Authorization ID Anonce',
    168: 'Authorization ID Proof',
    169: 'AMP Capabilities',
    255: 'Reserved',
}  # type: dict[int, str]


class ElementIDExtension(Vendor):
    """IEEE 802.11 Element ID Extensions [:ieee:`802.11-2020`, Table 9-92]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, str]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ieee802_11.element_id_extension.DATA`).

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
    ElementIDExtension()
