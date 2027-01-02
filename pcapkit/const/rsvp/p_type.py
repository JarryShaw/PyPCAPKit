# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Policy Elements (P-Types)
====================================

.. module:: pcapkit.const.rsvp.p_type

This module contains the constant enumeration for **RSVP Policy Elements (P-Types)**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.p_type.PType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PType']


class PType(EnumRegistry, IntEnum):
    """[PType] RSVP Policy Elements (P-Types)"""

    #: PREEMPTION_PRI [:rfc:`3181`]
    PREEMPTION_PRI = 1

    #: AUTH_USER [:rfc:`3182`]
    AUTH_USER = 2

    #: AUTH_APP [:rfc:`3182`]
    AUTH_APP = 3

    #: AUTH_SESSION [:rfc:`3520`]
    AUTH_SESSION = 4

    #: ADMISSION_PRI [:rfc:`6401`]
    ADMISSION_PRI = 5

    #: APP_RESOURCE_PRI [:rfc:`6401`]
    APP_RESOURCE_PRI = 6

    #: REC_PROXY_CONTROL [:rfc:`5946`]
    REC_PROXY_CONTROL = 7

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
    def _missing_(cls, value: int) -> PType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
