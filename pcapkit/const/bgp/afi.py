# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Address Family Numbers
============================

.. module:: pcapkit.const.bgp.afi

This module contains the constant enumeration for **Address Family Numbers**,
which is automatically generated from :class:`pcapkit.vendor.bgp.afi.AFI`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AFI']


class AFI(EnumRegistry, IntEnum):
    """[AFI] Address Family Numbers"""

    #: Reserved
    Reserved_0 = 0

    #: IP (IP version 4)
    IP = 1

    #: IP6 (IP version 6)
    IP6 = 2

    #: NSAP
    NSAP = 3

    #: HDLC (8-bit multidrop)
    HDLC = 4

    #: BBN 1822
    BBN_1822 = 5

    #: 802 (includes all 802 media plus Ethernet "canonical format")
    AFI_802 = 6

    #: E.163
    E_163 = 7

    #: E.164 (SMDS, Frame Relay, ATM)
    E_164 = 8

    #: F.69 (Telex)
    F_69 = 9

    #: X.121 (X.25, Frame Relay)
    X_121 = 10

    #: IPX
    IPX = 11

    #: Appletalk
    Appletalk = 12

    #: Decnet IV
    Decnet_IV = 13

    #: Banyan Vines
    Banyan_Vines = 14

    #: E.164 with NSAP format subaddress [ATM Forum UNI 3.1. October 1995.][Andy
    #: Malis]
    E_164_with_NSAP_format_subaddress = 15

    #: DNS (Domain Name System)
    DNS = 16

    #: Distinguished Name [Charles Lynn]
    Distinguished_Name = 17

    #: AS Number [Charles Lynn]
    AS_Number = 18

    #: XTP over IP version 4 [Mike Saul]
    XTP_over_IP_version_4 = 19

    #: XTP over IP version 6 [Mike Saul]
    XTP_over_IP_version_6 = 20

    #: XTP native mode XTP [Mike Saul]
    XTP_native_mode_XTP = 21

    #: Fibre Channel World-Wide Port Name [Mark Bakke]
    Fibre_Channel_World_Wide_Port_Name = 22

    #: Fibre Channel World-Wide Node Name [Mark Bakke]
    Fibre_Channel_World_Wide_Node_Name = 23

    #: GWID [Subra Hegde]
    GWID = 24

    #: AFI for L2VPN information [:rfc:`4761`][:rfc:`6074`]
    AFI_for_L2VPN_information = 25

    #: MPLS-TP Section Endpoint Identifier [:rfc:`7212`]
    MPLS_TP_Section_Endpoint_Identifier = 26

    #: MPLS-TP LSP Endpoint Identifier [:rfc:`7212`]
    MPLS_TP_LSP_Endpoint_Identifier = 27

    #: MPLS-TP Pseudowire Endpoint Identifier [:rfc:`7212`]
    MPLS_TP_Pseudowire_Endpoint_Identifier = 28

    #: MT IP: Multi-Topology IP version 4 [:rfc:`7307`]
    MT_IP_Multi_Topology_IP_version_4 = 29

    #: MT IPv6: Multi-Topology IP version 6 [:rfc:`7307`]
    MT_IPv6_Multi_Topology_IP_version_6 = 30

    #: BGP SFC [:rfc:`9015`]
    BGP_SFC = 31

    #: EIGRP Common Service Family [Donnie Savage]
    EIGRP_Common_Service_Family = 16384

    #: EIGRP IPv4 Service Family [Donnie Savage]
    EIGRP_IPv4_Service_Family = 16385

    #: EIGRP IPv6 Service Family [Donnie Savage]
    EIGRP_IPv6_Service_Family = 16386

    #: LISP Canonical Address Format (LCAF) [David Meyer]
    LISP_Canonical_Address_Format = 16387

    #: BGP-LS [:rfc:`9552`]
    BGP_LS = 16388

    #: 48-bit MAC [:rfc:`7042`]
    AFI_48_bit_MAC = 16389

    #: 64-bit MAC [:rfc:`7042`]
    AFI_64_bit_MAC = 16390

    #: OUI [:rfc:`7961`]
    OUI = 16391

    #: MAC/24 [:rfc:`7961`]
    MAC_24 = 16392

    #: MAC/40 [:rfc:`7961`]
    MAC_40 = 16393

    #: IPv6/64 [:rfc:`7961`]
    IPv6_64 = 16394

    #: RBridge Port ID [:rfc:`7961`]
    RBridge_Port_ID = 16395

    #: TRILL Nickname [:rfc:`7455`]
    TRILL_Nickname = 16396

    #: Universally Unique Identifier (UUID) [Nischal Sheth]
    Universally_Unique_Identifier = 16397

    #: Routing Policy AFI [draft-ietf-idr-rpd-02]
    Routing_Policy_AFI = 16398

    #: MPLS Namespaces [draft-kaliraj-bess-bgp-sig-private-mpls-labels-03]
    MPLS_Namespaces = 16399

    #: Reserved
    Reserved_65535 = 65535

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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> AFI:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 32 <= value <= 16383:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 16400 <= value <= 65534:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
