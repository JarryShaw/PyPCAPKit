# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Requested-Location-Info Attribute (Attribute 132)
=======================================================

.. module:: pcapkit.const.radius.requested_location_info

This module contains the constant enumeration for **Requested-Location-Info Attribute (Attribute 132)**,
which is automatically generated from :class:`pcapkit.vendor.radius.requested_location_info.RequestedLocationInfo`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['RequestedLocationInfo']


class RequestedLocationInfo(EnumRegistry, IntEnum):
    """[RequestedLocationInfo] Requested-Location-Info Attribute (Attribute 132)"""

    #: CIVIC_LOCATION [:rfc:`5580`]
    CIVIC_LOCATION = 1

    #: GEO_LOCATION [:rfc:`5580`]
    GEO_LOCATION = 2

    #: USERS_LOCATION [:rfc:`5580`]
    USERS_LOCATION = 4

    #: NAS_LOCATION [:rfc:`5580`]
    NAS_LOCATION = 8

    #: FUTURE_REQUESTS [:rfc:`5580`]
    FUTURE_REQUESTS = 16

    #: NONE [:rfc:`5580`]
    NONE = 32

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> RequestedLocationInfo:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
