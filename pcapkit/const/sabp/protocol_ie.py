# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""SABP protocol IE identifiers, 3GPP TS 25.419.
===================================================

.. module:: pcapkit.const.sabp.protocol_ie

This module contains the constant enumeration for **SABP protocol IE identifiers, 3GPP TS 25.419.**,
which is automatically generated from :class:`pcapkit.vendor.sabp.protocol_ie.ProtocolIE`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ProtocolIE']


class ProtocolIE(EnumRegistry, IntEnum):
    """[ProtocolIE] SABP protocol IE identifiers, 3GPP TS 25.419."""

    Broadcast_Message_Content = 0

    Category = 1

    Cause = 2

    Criticality_Diagnostics = 3

    Data_Coding_Scheme = 4

    Failure_List = 5

    Message_Identifier = 6

    New_Serial_Number = 7

    Number_of_Broadcasts_Completed_List = 8

    Number_of_Broadcasts_Requested = 9

    Old_Serial_Number = 10

    Radio_Resource_Loading_List = 11

    Recovery_Indication = 12

    Repetition_Period = 13

    Serial_Number = 14

    Service_Areas_List = 15

    MessageStructure = 16

    TypeOfError = 17

    Paging_ETWS_Indicator = 18

    Warning_Type = 19

    WarningSecurityInfo = 20

    Broadcast_Message_Content_Validity_Indicator = 21

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`).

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
    def _missing_(cls, value: int) -> ProtocolIE:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
