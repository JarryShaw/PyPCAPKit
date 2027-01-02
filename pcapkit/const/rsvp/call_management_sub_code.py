# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 32 Call Management
=========================================

.. module:: pcapkit.const.rsvp.call_management_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 32 Call Management**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.call_management_sub_code.CallManagementSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['CallManagementSubCode']


class CallManagementSubCode(EnumRegistry, IntEnum):
    """[CallManagementSubCode] RSVP Sub-Codes - 32 Call Management"""

    #: Call ID Contention [:rfc:`4974`]
    Call_ID_Contention = 1

    #: Connections still Exist [:rfc:`4974`]
    Connections_still_Exist = 2

    #: Unknown Call ID [:rfc:`4974`]
    Unknown_Call_ID = 3

    #: Duplicate Call [:rfc:`4974`]
    Duplicate_Call = 4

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
    def _missing_(cls, value: int) -> CallManagementSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
