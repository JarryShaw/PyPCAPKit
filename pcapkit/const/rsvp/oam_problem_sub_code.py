# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 40 OAM Problem
=====================================

.. module:: pcapkit.const.rsvp.oam_problem_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 40 OAM Problem**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.oam_problem_sub_code.OAMProblemSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['OAMProblemSubCode']


class OAMProblemSubCode(EnumRegistry, IntEnum):
    """[OAMProblemSubCode] RSVP Sub-Codes - 40 OAM Problem"""

    #: Reserved [:rfc:`7260`]
    Reserved_0 = 0

    #: MEP establishment not supported [:rfc:`7260`]
    MEP_establishment_not_supported = 1

    #: MIP establishment not supported [:rfc:`7260`]
    MIP_establishment_not_supported = 2

    #: Unsupported OAM Type [:rfc:`7260`]
    Unsupported_OAM_Type = 3

    #: Configuration Error [:rfc:`7260`]
    Configuration_Error = 4

    #: OAM Type Mismatch [:rfc:`7260`]
    OAM_Type_Mismatch = 5

    #: Unsupported OAM Function [:rfc:`7260`]
    Unsupported_OAM_Function = 6

    #: Unsupported OAM Version [:rfc:`7369`]
    Unsupported_OAM_Version = 7

    #: Unsupported MD Level [:rfc:`7369`]
    Unsupported_MD_Level = 8

    #: Unknown MD Name Format [:rfc:`7369`]
    Unknown_MD_Name_Format = 9

    #: Unknown MA Name Format [:rfc:`7369`]
    Unknown_MA_Name_Format = 10

    #: Name Length Problem [:rfc:`7369`]
    Name_Length_Problem = 11

    #: Unsupported CC Interval [:rfc:`7369`]
    Unsupported_CC_Interval = 12

    #: Unsupported BFD Version [:rfc:`7487`]
    Unsupported_BFD_Version = 13

    #: Unsupported BFD Encapsulation format [:rfc:`7487`]
    Unsupported_BFD_Encapsulation_format = 14

    #: Unsupported BFD Authentication Type [:rfc:`7487`]
    Unsupported_BFD_Authentication_Type = 15

    #: Mismatch of BFD Authentication Key ID [:rfc:`7487`]
    Mismatch_of_BFD_Authentication_Key_ID = 16

    #: Unsupported Timestamp Format [:rfc:`7487`]
    Unsupported_Timestamp_Format = 17

    #: Unsupported Delay Mode [:rfc:`7487`]
    Unsupported_Delay_Mode = 18

    #: Unsupported Loss Mode [:rfc:`7487`]
    Unsupported_Loss_Mode = 19

    #: Delay variation unsupported [:rfc:`7487`]
    Delay_variation_unsupported = 20

    #: Dyadic mode unsupported [:rfc:`7487`]
    Dyadic_mode_unsupported = 21

    #: Loopback mode unsupported [:rfc:`7487`]
    Loopback_mode_unsupported = 22

    #: Combined mode unsupported [:rfc:`7487`]
    Combined_mode_unsupported = 23

    #: Fault management signaling unsupported [:rfc:`7487`]
    Fault_management_signaling_unsupported = 24

    #: Unable to create fault management association [:rfc:`7487`]
    Unable_to_create_fault_management_association = 25

    #: Lock Failure [:rfc:`7571`]
    Lock_Failure = 26

    #: Unlock Failure [:rfc:`7571`]
    Unlock_Failure = 27

    #: Loopback Failure [:rfc:`7571`]
    Loopback_Failure = 28

    #: Exit Loopback Failure [:rfc:`7571`]
    Exit_Loopback_Failure = 29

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
    def _missing_(cls, value: int) -> OAMProblemSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 30 <= value <= 32767:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 32768 <= value <= 65535:
            #: Reserved for Private Use [:rfc:`7260`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return cls._unregistered_member(value, 'Unassigned')
