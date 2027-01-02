# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSerPool Error Causes
===========================

.. module:: pcapkit.const.rserpool.error_cause

This module contains the constant enumeration for **RSerPool Error Causes**,
which is automatically generated from :class:`pcapkit.vendor.rserpool.error_cause.ErrorCause`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ErrorCause']


class ErrorCause(EnumRegistry, IntEnum):
    """[ErrorCause] RSerPool Error Causes"""

    #: Unspecified Error [:rfc:`5354`]
    Unspecified_Error = 0x0000

    #: Unrecognized Parameter [:rfc:`5354`]
    Unrecognized_Parameter = 0x0001

    #: Unrecognized Message [:rfc:`5354`]
    Unrecognized_Message = 0x0002

    #: Invalid Values [:rfc:`5354`]
    Invalid_Values = 0x0003

    #: Non-unique PE Identifier [:rfc:`5354`]
    Non_unique_PE_Identifier = 0x0004

    #: Inconsistent Pooling Policy [:rfc:`5354`]
    Inconsistent_Pooling_Policy = 0x0005

    #: Lack of Resources [:rfc:`5354`]
    Lack_of_Resources = 0x0006

    #: Inconsistent Transport Type [:rfc:`5354`]
    Inconsistent_Transport_Type = 0x0007

    #: Inconsistent Data/Control Configuration [:rfc:`5354`]
    Inconsistent_Data_Control_Configuration = 0x0008

    #: Unknown Pool Handle [:rfc:`5354`]
    Unknown_Pool_Handle = 0x0009

    #: Rejected due to security considerations [:rfc:`5354`]
    Rejected_due_to_security_considerations = 0x000A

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
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ErrorCause:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x000B <= value <= 0xFFFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
