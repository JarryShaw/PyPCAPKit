# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Error Codes and Globally-Defined Error Value Sub-Codes
=================================================================

.. module:: pcapkit.const.rsvp.error_code

This module contains the constant enumeration for **RSVP Error Codes and Globally-Defined Error Value Sub-Codes**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.error_code.ErrorCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ErrorCode']


class ErrorCode(EnumRegistry, IntEnum):
    """[ErrorCode] RSVP Error Codes and Globally-Defined Error Value Sub-Codes"""

    #: Confirmation [:rfc:`2205`]
    Confirmation = 0

    #: Admission Control Failure [:rfc:`2205`][:rfc:`5946`]
    Admission_Control_Failure = 1

    #: Policy Control Failure [:rfc:`2205`][:rfc:`5946`]
    Policy_Control_Failure = 2

    #: No path information for this Resv message. [:rfc:`2205`]
    No_path_information_for_this_Resv_message = 3

    #: No sender information for this Resv message. [:rfc:`2205`]
    No_sender_information_for_this_Resv_message = 4

    #: Conflicting reservation style [:rfc:`2205`]
    Conflicting_reservation_style = 5

    #: Unknown reservation style [:rfc:`2205`]
    Unknown_reservation_style = 6

    #: Conflicting dest ports [:rfc:`2205`]
    Conflicting_dest_ports = 7

    #: Conflicting sender ports [:rfc:`2205`]
    Conflicting_sender_ports = 8

    #: Service preempted [:rfc:`2205`]
    Service_preempted = 12

    #: Unknown object class [:rfc:`2205`]
    Unknown_object_class = 13

    #: Unknown object C-Type [:rfc:`2205`]
    Unknown_object_C_Type = 14

    #: Reserved for API [:rfc:`2205`]
    Reserved_for_API = 20

    #: Traffic Control Error [:rfc:`2205`]
    Traffic_Control_Error = 21

    #: Traffic Control System error [:rfc:`2205`]
    Traffic_Control_System_error = 22

    #: RSVP System Error [:rfc:`2205`]
    RSVP_System_Error = 23

    #: Routing Problem [:rfc:`3209`]
    Routing_Problem = 24

    #: Notify Error [:rfc:`3209`]
    Notify_Error = 25

    #: NEW-AGGREGATE-NEEDED [:rfc:`3175`]
    NEW_AGGREGATE_NEEDED = 26

    #: Diffserv Error [:rfc:`3270`]
    Diffserv_Error = 27

    #: Diff-Serv-aware TE Error [:rfc:`4124`]
    Diff_Serv_aware_TE_Error = 28

    #: Unknown Attributes TLV [:rfc:`5420`]
    Unknown_Attributes_TLV = 29

    #: Unknown Attributes Bit [:rfc:`5420`]
    Unknown_Attributes_Bit = 30

    #: Alarms [:rfc:`4783`]
    Alarms = 31

    #: Call Management [:rfc:`4974`]
    Call_Management = 32

    #: User Error Spec [:rfc:`5284`]
    User_Error_Spec = 33

    #: Reroute [:rfc:`5710`]
    Reroute = 34

    #: Handover Procedure Failure [:rfc:`5852`]
    Handover_Procedure_Failure = 35

    #: Unrecoverable Receiver Proxy Error [:rfc:`5946`]
    Unrecoverable_Receiver_Proxy_Error = 36

    #: RSVP over MPLS Problem [:rfc:`6016`]
    RSVP_over_MPLS_Problem = 37

    #: LSP Hierarchy Issue [:rfc:`6107`]
    LSP_Hierarchy_Issue = 38

    #: VCAT Call Management [:rfc:`6344`]
    VCAT_Call_Management = 39

    #: OAM Problem [:rfc:`7260`]
    OAM_Problem = 40

    #: Duplicate TLV [:rfc:`8169`]
    Duplicate_TLV = 41

    #: Duplicate sub-TLV [:rfc:`8169`]
    Duplicate_sub_TLV = 42

    #: RTM_SET TLV Absent [:rfc:`8169`]
    RTM_SET_TLV_Absent = 43

    #: FRR Bypass Assignment Error [:rfc:`8271`]
    FRR_Bypass_Assignment_Error = 44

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
    def _missing_(cls, value: int) -> ErrorCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 9 <= value <= 11:
            #: Reserved [:rfc:`2205`]
            return cls._unregistered_member(value, 'Reserved')
        if 15 <= value <= 19:
            #: Reserved [:rfc:`2205`]
            return cls._unregistered_member(value, 'Reserved')
        if 45 <= value <= 251:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 252 <= value <= 255:
            #: Reserved for Private Use [:rfc:`2205`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
