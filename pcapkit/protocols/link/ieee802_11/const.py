# -*- coding: utf-8 -*-
"""constants for IEEE 802.11 MAC headers

.. versionadded:: 1.7.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.ieee802_11.control_subtype import ControlSubtype as Enum_ControlSubtype
from pcapkit.const.ieee802_11.data_subtype import DataSubtype as Enum_DataSubtype
from pcapkit.const.ieee802_11.extension_subtype import ExtensionSubtype as Enum_ExtensionSubtype
from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype as Enum_ManagementSubtype
from pcapkit.const.ieee802_11.type import Type as Enum_Type

if TYPE_CHECKING:
    from typing import Type

    from pcapkit.protocols.link.ieee802_11.protocol import Subtype

__all__ = ['SUBTYPE', 'CONTROL_WITH_ADDR2', 'DATA_WITH_BODY', 'AUTHENTICATION_WITH_ELEMENTS']

#: Subtype registry of each frame type (:ieee:`802.11-2020`, Table 9-1).
SUBTYPE = {
    Enum_Type.Management: Enum_ManagementSubtype,
    Enum_Type.Control: Enum_ControlSubtype,
    Enum_Type.Data: Enum_DataSubtype,
    Enum_Type.Extension: Enum_ExtensionSubtype,
}  # type: dict[int, Type[Subtype]]

#: Control frame subtypes whose MAC header carries a TA (or BSSID) as
#: Address 2 after the RA; :ieee:`802.11-2020` §9.3.1, *Control frames*, and
#: :ieee:`802.11ax-2021` for ``Trigger``. CTS and Ack carry the RA alone. A
#: Control Frame Extension frame takes the six octets after the RA as Address 2,
#: as the Linux kernel's ``ieee80211_hdrlen()`` reads it; in a DMG DTS
#: (extension 6) they are NAV-SA rather than a TA, and NAV-DA stays in the body.
CONTROL_WITH_ADDR2 = frozenset({
    Enum_ControlSubtype.Trigger,
    Enum_ControlSubtype.TACK,
    Enum_ControlSubtype.Beamforming_Report_Poll,
    Enum_ControlSubtype.VHT_HE_NDP_Announcement,
    Enum_ControlSubtype.Control_Frame_Extension,
    Enum_ControlSubtype.Block_Ack_Request,
    Enum_ControlSubtype.Block_Ack,
    Enum_ControlSubtype.PS_Poll,
    Enum_ControlSubtype.RTS,
    Enum_ControlSubtype.CF_End,
    Enum_ControlSubtype.CF_End_CF_ACK,
})

#: Data frame subtypes that carry a frame body, an MSDU or an A-MSDU
#: (:ieee:`802.11-2020`, Table 9-1): those not marked *(no data)* nor reserved.
#:
#: .. versionadded:: 1.9.0
DATA_WITH_BODY = frozenset({
    Enum_DataSubtype.Data,
    Enum_DataSubtype.QoS_Data,
    Enum_DataSubtype.QoS_Data_CF_ACK,
    Enum_DataSubtype.QoS_Data_CF_Poll,
    Enum_DataSubtype.QoS_Data_CF_ACK_CF_Poll,
})

#: Authentication algorithm numbers whose Authentication frame body runs from
#: the Status Code straight into elements (:ieee:`802.11-2020` §9.3.3.11,
#: Table 9-41): Open System, Shared Key, Fast BSS Transition and FILS Shared
#: Key authentication without PFS. Any other leads with fields of its own, as
#: Wireshark's ``packet-ieee80211.c`` reads them.
#:
#: .. versionadded:: 1.12.0
AUTHENTICATION_WITH_ELEMENTS = frozenset({0, 1, 2, 4})
