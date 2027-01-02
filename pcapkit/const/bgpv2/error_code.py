# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP-2 Error Codes
=======================

.. module:: pcapkit.const.bgpv2.error_code

This module contains the constant enumeration for **BGP-2 Error Codes**,
which is automatically generated from :class:`pcapkit.vendor.bgpv2.error_code.ErrorCode`.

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
    """[ErrorCode] BGP-2 Error Codes [RFC 1163]"""

    #: Message Header Error [:rfc:`1163`] [:rfc:`1267`]
    Message_Header_Error = 1

    #: OPEN Message Error [:rfc:`1163`] [:rfc:`1267`]
    OPEN_Message_Error = 2

    #: UPDATE Message Error [:rfc:`1163`] [:rfc:`1267`]
    UPDATE_Message_Error = 3

    #: Hold Timer Expired [:rfc:`1163`] [:rfc:`1267`]
    Hold_Timer_Expired = 4

    #: Finite State Machine Error [:rfc:`1163`] [:rfc:`1267`]
    Finite_State_Machine_Error = 5

    #: Cease [:rfc:`1163`] [:rfc:`1267`]
    Cease = 6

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
        #: undefined, which the receiver logs [:rfc:`1163#section-6.4`]
        return cls._unregistered_member(value, 'Unassigned')
