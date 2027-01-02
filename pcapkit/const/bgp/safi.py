# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Subsequent Address Family Identifiers (SAFI)
==================================================

.. module:: pcapkit.const.bgp.safi

This module contains the constant enumeration for **Subsequent Address Family Identifiers (SAFI)**,
which is automatically generated from :class:`pcapkit.vendor.bgp.safi.SAFI`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SAFI']


class SAFI(EnumRegistry, IntEnum):
    """[SAFI] Subsequent Address Family Identifiers (SAFI)"""

    #: Reserved [:rfc:`4760`]
    Reserved_0 = 0

    #: Network Layer Reachability Information used      for unicast forwarding
    #: [:rfc:`4760`]
    Network_Layer_Reachability_Information_used_for_unicast_forwarding = 1

    #: Network Layer Reachability Information used      for multicast forwarding
    #: [:rfc:`4760`]
    Network_Layer_Reachability_Information_used_for_multicast_forwarding = 2

    #: Reserved [:rfc:`4760`]
    Reserved_3 = 3

    #: Network Layer Reachability Information (NLRI)    with MPLS Labels
    #: [:rfc:`8277`]
    Network_Layer_Reachability_Information_with_MPLS_Labels = 4

    #: MCAST-VPN [:rfc:`6514`]
    MCAST_VPN = 5

    #: Network Layer Reachability Information used      for Dynamic Placement of
    #: Multi-Segment Pseudowires [:rfc:`7267`]
    Network_Layer_Reachability_Information_used_for_Dynamic_Placement_of_Multi_Segment_Pseudowires = 6

    #: Encapsulation SAFI (OBSOLETE) [:rfc:`9012`]
    Encapsulation_SAFI = 7

    #: MCAST-VPLS [:rfc:`7117`]
    MCAST_VPLS = 8

    #: BGP SFC [:rfc:`9015`]
    BGP_SFC = 9

    #: Tunnel SAFI [Gargi Nalawade][draft-nalawade-kapoor-tunnel-safi-01]
    Tunnel_SAFI = 64

    #: Virtual Private LAN Service (VPLS) [:rfc:`4761`][:rfc:`6074`]
    Virtual_Private_LAN_Service = 65

    #: BGP MDT SAFI [:rfc:`6037`]
    BGP_MDT_SAFI = 66

    #: BGP 4over6 SAFI [:rfc:`5747`]
    BGP_4over6_SAFI = 67

    #: BGP 6over4 SAFI [Yong Cui]
    BGP_6over4_SAFI = 68

    #: Layer-1 VPN auto-discovery information [:rfc:`5195`]
    Layer_1_VPN_auto_discovery_information = 69

    #: BGP EVPNs [:rfc:`7432`]
    BGP_EVPNs = 70

    #: BGP-LS [:rfc:`9552`]
    BGP_LS = 71

    #: BGP-LS-VPN [:rfc:`9552`]
    BGP_LS_VPN = 72

    #: SR Policy SAFI [:rfc:`9830`]
    SR_Policy_SAFI = 73

    #: SD-WAN Capabilities [draft-ietf-idr-sdwan-edge-discovery-03]
    SD_WAN_Capabilities = 74

    #: Routing Policy SAFI [draft-ietf-idr-rpd-02]
    Routing_Policy_SAFI = 75

    #: Classful Transport (CT) [:rfc:`9832`]
    Classful_Transport = 76

    #: Tunneled Traffic Flowspec [draft-ietf-idr-flowspec-nvo3-10]
    Tunneled_Traffic_Flowspec = 77

    #: MCAST-TREE [draft-ietf-bess-bgp-multicast-03]
    MCAST_TREE = 78

    #: BGP-DPS (Dynamic Path Selection)
    #: [https://eos.arista.com/eos-4-26-2f/dps-vpn-scaling-using-bgp] [Venkit
    #: Kasiviswanathan]
    BGP_DPS = 79

    #: BGP-LS-SPF [:rfc:`9815`]
    BGP_LS_SPF = 80

    #: Unreachability Information SAFI [Jeff
    #: Tantsura][draft-tantsura-idr-unreachability-safi-01]
    Unreachability_Information_SAFI = 81

    #: Unassigned
    Unassigned_82 = 82

    #: BGP CAR [:rfc:`9871`]
    BGP_CAR = 83

    #: BGP VPN CAR [:rfc:`9871`]
    BGP_VPN_CAR = 84

    #: BGP-MUP SAFI [draft-mpmz-bess-mup-safi-00]
    BGP_MUP_SAFI = 85

    #: MPLS-labeled VPN address [:rfc:`4364`][:rfc:`8277`][:rfc:`9252`]
    MPLS_labeled_VPN_address = 128

    #: Multicast for BGP/MPLS IP Virtual Private        Networks (VPNs)
    #: [:rfc:`6513`][:rfc:`6514`]
    Multicast_for_BGP_MPLS_IP_Virtual_Private_Networks = 129

    #: Route Target constrains [:rfc:`4684`]
    Route_Target_constrains = 132

    #: Dissemination of Flow Specification rules [:rfc:`8955`]
    Dissemination_of_Flow_Specification_rules = 133

    #: L3VPN Dissemination of Flow Specification rules [:rfc:`8955`]
    L3VPN_Dissemination_of_Flow_Specification_rules = 134

    #: VPN auto-discovery [draft-ietf-l3vpn-bgpvpn-auto-08]
    VPN_auto_discovery = 140

    #: Reserved [:rfc:`4760`]
    Reserved_255 = 255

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
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> SAFI:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 10 <= value <= 63:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 86 <= value <= 127:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 130 <= value <= 131:
            #: Reserved [:rfc:`4760`]
            return cls._unregistered_member(value, 'Reserved')
        if 135 <= value <= 139:
            #: Reserved [:rfc:`4760`]
            return cls._unregistered_member(value, 'Reserved')
        if 141 <= value <= 240:
            #: Reserved [:rfc:`4760`]
            return cls._unregistered_member(value, 'Reserved')
        if 241 <= value <= 254:
            #: Reserved for Private Use [:rfc:`4760`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
