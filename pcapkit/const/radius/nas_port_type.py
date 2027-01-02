# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 61, NAS-Port-Type
===================================================

.. module:: pcapkit.const.radius.nas_port_type

This module contains the constant enumeration for **Values for RADIUS Attribute 61, NAS-Port-Type**,
which is automatically generated from :class:`pcapkit.vendor.radius.nas_port_type.NASPortType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['NASPortType']


class NASPortType(EnumRegistry, IntEnum):
    """[NASPortType] Values for RADIUS Attribute 61, NAS-Port-Type"""

    #: Async [:rfc:`2865`]
    Async = 0

    #: Sync [:rfc:`2865`]
    Sync = 1

    #: ISDN Sync [:rfc:`2865`]
    ISDN_Sync = 2

    #: ISDN Async V.120 [:rfc:`2865`]
    ISDN_Async_V_120 = 3

    #: ISDN Async V.110 [:rfc:`2865`]
    ISDN_Async_V_110 = 4

    #: Virtual [:rfc:`2865`]
    Virtual = 5

    #: PIAFS [:rfc:`2865`]
    PIAFS = 6

    #: HDLC Clear Channel [:rfc:`2865`]
    HDLC_Clear_Channel = 7

    #: X.25 [:rfc:`2865`]
    X_25 = 8

    #: X.75 [:rfc:`2865`]
    X_75 = 9

    #: G.3 Fax [:rfc:`2865`]
    G_3_Fax = 10

    #: SDSL - Symmetric DSL [:rfc:`2865`]
    SDSL_Symmetric_DSL = 11

    #: ADSL-CAP - Asymmetric DSL, Carrierless Amplitude Phase Modulation
    #: [:rfc:`2865`]
    ADSL_CAP_Asymmetric_DSL_Carrierless_Amplitude_Phase_Modulation = 12

    #: ADSL-DMT - Asymmetric DSL, Discrete Multi-Tone [:rfc:`2865`]
    ADSL_DMT_Asymmetric_DSL_Discrete_Multi_Tone = 13

    #: IDSL - ISDN Digital Subscriber Line [:rfc:`2865`]
    IDSL_ISDN_Digital_Subscriber_Line = 14

    #: Ethernet [:rfc:`2865`]
    Ethernet = 15

    #: xDSL - Digital Subscriber Line of unknown type [:rfc:`2865`]
    xDSL_Digital_Subscriber_Line_of_unknown_type = 16

    #: Cable [:rfc:`2865`]
    Cable = 17

    #: Wireless - Other [:rfc:`2865`]
    Wireless_Other = 18

    #: Wireless - IEEE 802.11 [:rfc:`2865`]
    Wireless_IEEE_802_11 = 19

    #: Token-Ring [:rfc:`3580`]
    Token_Ring = 20

    #: FDDI [:rfc:`3580`]
    FDDI = 21

    #: Wireless - CDMA2000 [Pete McCann]
    Wireless_CDMA2000 = 22

    #: Wireless - UMTS [Pete McCann]
    Wireless_UMTS = 23

    #: Wireless - 1X-EV [Pete McCann]
    Wireless_1X_EV = 24

    #: IAPP ["IEEE Trial-Use Recommended Practice for Multi-Vendor Access Point
    #: Interoperability via an Inter-Access Point Protocol Across Distribution
    #: Systems Supporting IEEE 802.11 Operation", IEEE 802.11F, June 2003.][Stuart
    #: Kerry]
    IAPP = 25

    #: FTTP - Fiber to the Premises [Tim Nyce]
    FTTP_Fiber_to_the_Premises = 26

    #: Wireless - IEEE 802.16 ["IEEE Standard for Local and metropolitan area
    #: networks, Part 16: Air Interface for Fixed and Mobile Broadband Wireless
    #: Access Systems, Amendment2: Physical and Medium Access Control Layers for
    #: Combined Fixed and Mobile Operation in Licensed Bands", IEEE 802.16,
    #: February 2006.]
    Wireless_IEEE_802_16 = 27

    #: Wireless - IEEE 802.20 [Mobile Broadband Wireless Access (MBWA), IEEE
    #: Standard, IEEE 802.20, Work in Progress.]
    Wireless_IEEE_802_20 = 28

    #: Wireless - IEEE 802.22 [Wireless Regional Area Networks (WRAN), IEEE
    #: Standard, IEEE 802.22, Work in Progress.]
    Wireless_IEEE_802_22 = 29

    #: PPPoA - PPP over ATM [:rfc:`4603`]
    PPPoA_PPP_over_ATM = 30

    #: PPPoEoA - PPP over Ethernet over ATM [:rfc:`4603`]
    PPPoEoA_PPP_over_Ethernet_over_ATM = 31

    #: PPPoEoE - PPP over Ethernet over Ethernet [:rfc:`4603`]
    PPPoEoE_PPP_over_Ethernet_over_Ethernet = 32

    #: PPPoEoVLAN - PPP over Ethernet over VLAN [:rfc:`4603`]
    PPPoEoVLAN_PPP_over_Ethernet_over_VLAN = 33

    #: PPPoEoQinQ - PPP over Ethernet over IEEE 802.1QinQ [:rfc:`4603`]
    PPPoEoQinQ_PPP_over_Ethernet_over_IEEE_802_1QinQ = 34

    #: xPON - Passive Optical Network [Christian Hublet][Renxiang Yan]
    xPON_Passive_Optical_Network = 35

    #: Wireless - XGP [Tomohiro Ichida]
    Wireless_XGP = 36

    #: WiMAX Pre-Release 8 IWK Function [WMF-T37-008-R016v01
    #: PreRelease8-3GPP-IWK][Avi Lior]
    WiMAX_Pre_Release_8_IWK_Function = 37

    #: WIMAX-WIFI-IWK: WiMAX WIFI Interworking [WMF-T37-010-R016v01
    #: WiFi-WiMAX-IWK][Avi Lior]
    WIMAX_WIFI_IWK_WiMAX_WIFI_Interworking = 38

    #: WIMAX-SFF: Signaling Forwarding Function for LTE/3GPP2 [WMF-T37-004-R015v02
    #: 3GPP2-Interworking][Avi Lior]
    WIMAX_SFF_Signaling_Forwarding_Function_for_LTE_3GPP2 = 39

    #: WIMAX-HA-LMA: WiMAX HA and or LMA function [WMF-T33-001-R015 Network Stage
    #: 3][Avi Lior]
    WIMAX_HA_LMA_WiMAX_HA_and_or_LMA_function = 40

    #: WIMAX-DHCP: WIMAX DCHP service [WMF-T33-001-R015 Network Stage 3][Avi Lior]
    WIMAX_DHCP_WIMAX_DCHP_service = 41

    #: WIMAX-LBS: WiMAX location based service [WMF-T33-110-R015v01 LBS][Avi Lior]
    WIMAX_LBS_WiMAX_location_based_service = 42

    #: WIMAX-WVS: WiMAX voice service [WMF-T33-121-R020 WiMAX voice service][Avi
    #: Lior]
    WIMAX_WVS_WiMAX_voice_service = 43

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> NASPortType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
