# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP Capability Codes
==========================

.. module:: pcapkit.const.bgp.capability

This module contains the constant enumeration for **BGP Capability Codes**,
which is automatically generated from :class:`pcapkit.vendor.bgp.capability.Capability`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Capability']


class Capability(EnumRegistry, IntEnum):
    """[Capability] BGP Capability Codes"""

    #: Reserved [:rfc:`5492`]
    Reserved_0 = 0

    #: Multiprotocol Extensions for BGP-4 [:rfc:`2858`]
    Multiprotocol_Extensions_for_BGP_4 = 1

    #: Route Refresh Capability for BGP-4 [:rfc:`2918`]
    Route_Refresh_Capability_for_BGP_4 = 2

    #: Outbound Route Filtering Capability [:rfc:`5291`]
    Outbound_Route_Filtering_Capability = 3

    #: Multiple routes to a destination capability (deprecated) [:rfc:`8277`]
    Multiple_routes_to_a_destination_capability = 4

    #: Extended Next Hop Encoding [:rfc:`8950`]
    Extended_Next_Hop_Encoding = 5

    #: BGP Extended Message [:rfc:`8654`]
    BGP_Extended_Message = 6

    #: BGPsec Capability [:rfc:`8205`]
    BGPsec_Capability = 7

    #: Multiple Labels Capability [:rfc:`8277`]
    Multiple_Labels_Capability = 8

    #: BGP Role [:rfc:`9234`]
    BGP_Role = 9

    #: Graceful Restart Capability [:rfc:`4724`]
    Graceful_Restart_Capability = 64

    #: Support for 4-octet AS number capability [:rfc:`6793`]
    Support_for_4_octet_AS_number_capability = 65

    #: Deprecated (2003-03-06)
    Deprecated = 66

    #: Support for Dynamic Capability (capability specific)
    #: [draft-ietf-idr-dynamic-cap-13]
    Support_for_Dynamic_Capability = 67

    #: Multisession BGP Capability [draft-ietf-idr-bgp-multisession-03]
    Multisession_BGP_Capability = 68

    #: ADD-PATH Capability [:rfc:`7911`]
    ADD_PATH_Capability = 69

    #: Enhanced Route Refresh Capability [:rfc:`7313`]
    Enhanced_Route_Refresh_Capability = 70

    #: Long-Lived Graceful Restart (LLGR) Capability [:rfc:`9494`]
    Long_Lived_Graceful_Restart_Capability = 71

    #: Routing Policy Distribution [draft-ietf-idr-rpd-04]
    Routing_Policy_Distribution = 72

    #: FQDN Capability [draft-walton-bgp-hostname-capability-01]
    FQDN_Capability = 73

    #: BFD Strict-Mode Capability [draft-ietf-idr-bgp-bfd-strict-mode-13]
    BFD_Strict_Mode_Capability = 74

    #: Software Version Capability [draft-abraitis-bgp-version-capability-11]
    Software_Version_Capability = 75

    #: PATHS-LIMIT Capability [draft-abraitis-idr-addpath-paths-limit-00]
    PATHS_LIMIT_Capability = 76

    #: Link-Local Next Hop Capability [draft-white-linklocal-capability-04]
    Link_Local_Next_Hop_Capability = 77

    #: Edge Metadata Capability (TEMPORARY - registered 2025-05-06, extension
    #: registered 2026-04-03, expires 2027-05-06)
    #: [draft-ietf-idr-5g-edge-service-metadata-29]
    Edge_Metadata_Capability = 78

    #: Prestandard Route Refresh (deprecated) [:rfc:`8810`]
    Prestandard_Route_Refresh = 128

    #: Prestandard Outbound Route Filtering (deprecated), prestandard Routing
    #: Policy Distribution (deprecated) [:rfc:`8810`]
    Prestandard_Outbound_Route_Filtering_129 = 129

    #: Prestandard Outbound Route Filtering (deprecated) [:rfc:`8810`]
    Prestandard_Outbound_Route_Filtering_130 = 130

    #: Prestandard Multisession (deprecated) [:rfc:`8810`]
    Prestandard_Multisession = 131

    #: Prestandard FQDN (deprecated) [:rfc:`8810`]
    Prestandard_FQDN = 184

    #: Prestandard OPERATIONAL message (deprecated) [:rfc:`8810`]
    Prestandard_OPERATIONAL_message = 185

    #: Reserved [:rfc:`8810`]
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
    def _missing_(cls, value: int) -> Capability:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 10 <= value <= 63:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 79 <= value <= 127:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 132 <= value <= 183:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 186 <= value <= 238:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 239 <= value <= 254:
            #: Reserved for Experimental Use [:rfc:`8810`]
            return cls._unregistered_member(value, 'Reserved_for_Experimental_Use')
        return super()._missing_(value)
