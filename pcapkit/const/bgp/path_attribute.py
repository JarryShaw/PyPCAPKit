# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP Path Attributes
=========================

.. module:: pcapkit.const.bgp.path_attribute

This module contains the constant enumeration for **BGP Path Attributes**,
which is automatically generated from :class:`pcapkit.vendor.bgp.path_attribute.PathAttribute`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PathAttribute']


class PathAttribute(EnumRegistry, IntEnum):
    """[PathAttribute] BGP Path Attributes"""

    #: Reserved
    Reserved_0 = 0

    #: ORIGIN [:rfc:`4271`]
    ORIGIN = 1

    #: AS_PATH [:rfc:`4271`]
    AS_PATH = 2

    #: NEXT_HOP [:rfc:`4271`]
    NEXT_HOP = 3

    #: MULTI_EXIT_DISC [:rfc:`4271`]
    MULTI_EXIT_DISC = 4

    #: LOCAL_PREF [:rfc:`4271`]
    LOCAL_PREF = 5

    #: ATOMIC_AGGREGATE [:rfc:`4271`]
    ATOMIC_AGGREGATE = 6

    #: AGGREGATOR [:rfc:`4271`]
    AGGREGATOR = 7

    #: COMMUNITIES [:rfc:`1997`]
    COMMUNITIES = 8

    #: ORIGINATOR_ID [:rfc:`4456`]
    ORIGINATOR_ID = 9

    #: CLUSTER_LIST [:rfc:`4456`]
    CLUSTER_LIST = 10

    #: DPA (deprecated) [Chen, E., Bates, T., "Destination Preference Attribute for
    #: BGP", Work in progress, March 1996.][:rfc:`6938`]
    DPA = 11

    #: ADVERTISER  (historic) (deprecated) [:rfc:`1863`][:rfc:`4223`][:rfc:`6938`]
    ADVERTISER = 12

    #: RCID_PATH / CLUSTER_ID (Historic) (deprecated)
    #: [:rfc:`1863`][:rfc:`4223`][:rfc:`6938`]
    RCID_PATH_CLUSTER_ID = 13

    #: MP_REACH_NLRI [:rfc:`4760`]
    MP_REACH_NLRI = 14

    #: MP_UNREACH_NLRI [:rfc:`4760`]
    MP_UNREACH_NLRI = 15

    #: EXTENDED COMMUNITIES [Eric Rosen][draft-ramachandra-bgp-ext-communities-00][
    #: RFC-ietf-idr-rfc4360-bis-09]
    EXTENDED_COMMUNITIES = 16

    #: AS4_PATH [:rfc:`6793`]
    AS4_PATH = 17

    #: AS4_AGGREGATOR [:rfc:`6793`]
    AS4_AGGREGATOR = 18

    #: SAFI Specific Attribute (SSA) (deprecated) [Gargi Nalawade][draft-kapoor-nal
    #: awade-idr-bgp-ssa-00][draft-nalawade-idr-mdt-safi-00][draft-wijnands-mt-disc
    #: overy-00]
    SAFI_Specific_Attribute = 19

    #: Connector Attribute (deprecated) [:rfc:`6037`]
    Connector_Attribute = 20

    #: AS_PATHLIMIT (deprecated) [draft-ietf-idr-as-pathlimit-02]
    AS_PATHLIMIT = 21

    #: PMSI_TUNNEL [:rfc:`6514`]
    PMSI_TUNNEL = 22

    #: Tunnel Encapsulation [:rfc:`9012`]
    Tunnel_Encapsulation = 23

    #: Traffic Engineering [:rfc:`5543`]
    Traffic_Engineering = 24

    #: IPv6 Address Specific Extended Community [:rfc:`5701`]
    IPv6_Address_Specific_Extended_Community = 25

    #: AIGP [:rfc:`7311`]
    AIGP = 26

    #: PE Distinguisher Labels [:rfc:`6514`]
    PE_Distinguisher_Labels = 27

    #: BGP Entropy Label Capability Attribute (deprecated)
    #: [:rfc:`6790`][:rfc:`7447`]
    BGP_Entropy_Label_Capability_Attribute = 28

    #: BGP-LS Attribute [:rfc:`9552`]
    BGP_LS_Attribute = 29

    #: Deprecated [:rfc:`8093`]
    Deprecated_30 = 30

    #: Deprecated [:rfc:`8093`]
    Deprecated_31 = 31

    #: LARGE_COMMUNITY [:rfc:`8092`]
    LARGE_COMMUNITY = 32

    #: BGPsec_Path [:rfc:`8205`]
    BGPsec_Path = 33

    #: BGP Community Container Attribute (TEMPORARY - registered 2017-07-28,
    #: extension registered 2024-08-22, expires 2025-07-28)
    #: [draft-ietf-idr-wide-bgp-communities-11]
    BGP_Community_Container_Attribute = 34

    #: Only to Customer (OTC) [:rfc:`9234`]
    Only_to_Customer = 35

    #: BGP Domain Path (D-PATH) [:rfc:`10039`]
    BGP_Domain_Path = 36

    #: SFP attribute [:rfc:`9015`]
    SFP_attribute = 37

    #: BFD Discriminator [:rfc:`9026`]
    BFD_Discriminator = 38

    #: Next Hop Dependent Characteristic (NHC) [RFC-ietf-idr-nhc-07]
    Next_Hop_Dependent_Characteristic = 39

    #: BGP Prefix-SID [:rfc:`8669`]
    BGP_Prefix_SID = 40

    #: BIER [:rfc:`9793`]
    BIER = 41

    #: Edge Metadata Path Attribute (TEMPORARY - registered 2025-04-23, extension
    #: registered 2026-04-03, expires 2027-04-23)
    #: [draft-ietf-idr-5g-edge-service-metadata-27]
    Edge_Metadata_Path_Attribute = 42

    #: ATTR_SET [:rfc:`6368`]
    ATTR_SET = 128

    #: Deprecated [:rfc:`8093`]
    Deprecated_129 = 129

    #: Deprecated [:rfc:`8093`]
    Deprecated_241 = 241

    #: Deprecated [:rfc:`8093`]
    Deprecated_242 = 242

    #: Deprecated [:rfc:`8093`]
    Deprecated_243 = 243

    #: Reserved for development [:rfc:`2042`]
    Reserved_for_development = 255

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
    def _missing_(cls, value: int) -> PathAttribute:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 43 <= value <= 127:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 130 <= value <= 240:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 244 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
