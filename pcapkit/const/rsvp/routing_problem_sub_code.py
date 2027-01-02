# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 24 Routing Problem
=========================================

.. module:: pcapkit.const.rsvp.routing_problem_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 24 Routing Problem**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.routing_problem_sub_code.RoutingProblemSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['RoutingProblemSubCode']


class RoutingProblemSubCode(EnumRegistry, IntEnum):
    """[RoutingProblemSubCode] RSVP Sub-Codes - 24 Routing Problem"""

    #: Bad EXPLICIT_ROUTE object [:rfc:`3209`]
    Bad_EXPLICIT_ROUTE_object = 1

    #: Bad strict node [:rfc:`3209`]
    Bad_strict_node = 2

    #: Bad loose node [:rfc:`3209`]
    Bad_loose_node = 3

    #: Bad initial subobject [:rfc:`3209`]
    Bad_initial_subobject = 4

    #: No route available toward destination [:rfc:`3209`]
    No_route_available_toward_destination = 5

    #: Unacceptable label value [:rfc:`3209`]
    Unacceptable_label_value = 6

    #: RRO indicated routing loops [:rfc:`3209`]
    RRO_indicated_routing_loops = 7

    #: MPLS being negotiated, but a non-RSVP-capable router stands in the path
    #: [:rfc:`3209`]
    MPLS_being_negotiated_but_a_non_RSVP_capable_router_stands_in_the_path = 8

    #: MPLS label allocation failure [:rfc:`3209`]
    MPLS_label_allocation_failure = 9

    #: Unsupported L3PID [:rfc:`3209`]
    Unsupported_L3PID = 10

    #: Label Set [:rfc:`3473`]
    Label_Set = 11

    #: Switching Type [:rfc:`3473`]
    Switching_Type = 12

    #: Unassigned [:rfc:`3473`]
    Unassigned_13 = 13

    #: Unsupported Encoding [:rfc:`3473`]
    Unsupported_Encoding = 14

    #: Unsupported Link Protection [:rfc:`3473`]
    Unsupported_Link_Protection = 15

    #: Unknown Interface Index [:rfc:`3477`]
    Unknown_Interface_Index = 16

    #: Unsupported LSP Protection [:rfc:`4872`]
    Unsupported_LSP_Protection = 17

    #: PROTECTION object not applicable [:rfc:`4872`]
    PROTECTION_object_not_applicable = 18

    #: Bad PRIMARY_PATH_ROUTE object [:rfc:`4872`]
    Bad_PRIMARY_PATH_ROUTE_object = 19

    #: PRIMARY_PATH_ROUTE object not applicable [:rfc:`4872`]
    PRIMARY_PATH_ROUTE_object_not_applicable = 20

    #: LSP Segment Protection Failed [:rfc:`4873`]
    LSP_Segment_Protection_Failed = 21

    #: Re-routing limit exceeded [:rfc:`4920`]
    Re_routing_limit_exceeded = 22

    #: Unable to Branch [:rfc:`4875`]
    Unable_to_Branch = 23

    #: Unsupported LSP Integrity [:rfc:`4875`]
    Unsupported_LSP_Integrity = 24

    #: P2MP Re-Merge Detected [:rfc:`4875`]
    P2MP_Re_Merge_Detected = 25

    #: P2MP Re-Merge Parameter Mismatch [:rfc:`4875`]
    P2MP_Re_Merge_Parameter_Mismatch = 26

    #: ERO Resulted in Re-Merge [:rfc:`4875`]
    ERO_Resulted_in_Re_Merge = 27

    #: Contiguous LSP type not supported [:rfc:`5151`]
    Contiguous_LSP_type_not_supported = 28

    #: ERO conflicts with inter-domain signaling method [:rfc:`5151`]
    ERO_conflicts_with_inter_domain_signaling_method = 29

    #: Stitching unsupported [:rfc:`5150`]
    Stitching_unsupported = 30

    #: Unknown PCE-ID for PKS expansion [:rfc:`5553`]
    Unknown_PCE_ID_for_PKS_expansion = 31

    #: Unreachable PCE for PKS expansion [:rfc:`5553`]
    Unreachable_PCE_for_PKS_expansion = 32

    #: Unknown Path Key for PKS expansion [:rfc:`5553`]
    Unknown_Path_Key_for_PKS_expansion = 33

    #: ERO too large for MTU [:rfc:`5553`]
    ERO_too_large_for_MTU = 34

    #: Unknown Endpoint [:rfc:`6005`]
    Unknown_Endpoint = 35

    #: Unsupported Diversity Identifier Type [:rfc:`8390`]
    Unsupported_Diversity_Identifier_Type = 36

    #: Unsupported Exclude Route Subobject Type [:rfc:`4874`]
    Unsupported_Exclude_Route_Subobject_Type = 64

    #: Inconsistent Subobject [:rfc:`4874`]
    Inconsistent_Subobject = 65

    #: Local Node in Exclude Route [:rfc:`4874`]
    Local_Node_in_Exclude_Route = 66

    #: Route Blocked by Exclude Route [:rfc:`4874`]
    Route_Blocked_by_Exclude_Route = 67

    #: XRO Too Complex [:rfc:`4874`]
    XRO_Too_Complex = 68

    #: EXRS Too Complex [:rfc:`4874`]
    EXRS_Too_Complex = 69

    #: TE link label usage failure [:rfc:`8577`]
    TE_link_label_usage_failure = 70

    #: Label stack imposition failure [:rfc:`8577`]
    Label_stack_imposition_failure = 71

    #: Diversity not available [:rfc:`3476`]
    Diversity_not_available = 100

    #: Service level not available [:rfc:`3476`]
    Service_level_not_available = 101

    #: Invalid/Unknown connection ID [:rfc:`3476`]
    Invalid_Unknown_connection_ID = 102

    #: No route available toward              source (ASON) [:rfc:`3474`]
    No_route_available_toward_source = 103

    #: Unacceptable interface ID (ASON) [:rfc:`3474`]
    Unacceptable_interface_ID = 104

    #: Invalid/unknown call ID (ASON) [:rfc:`3474`]
    Invalid_unknown_call_ID = 105

    #: Invalid SPC interface ID/label (ASON) [:rfc:`3474`]
    Invalid_SPC_interface_ID_label = 106

    #: Unsupported WavelengthSelection symmetry value [:rfc:`7689`]
    Unsupported_WavelengthSelection_symmetry_value = 107

    #: Unsupported Wavelength Assignment value [:rfc:`7689`]
    Unsupported_Wavelength_Assignment_value = 108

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
    def _missing_(cls, value: int) -> RoutingProblemSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 37 <= value <= 63:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 72 <= value <= 99:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return cls._unregistered_member(value, 'Unassigned')
