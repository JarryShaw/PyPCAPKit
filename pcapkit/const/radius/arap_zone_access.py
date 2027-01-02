# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 72, ARAP-Zone-Access
======================================================

.. module:: pcapkit.const.radius.arap_zone_access

This module contains the constant enumeration for **Values for RADIUS Attribute 72, ARAP-Zone-Access**,
which is automatically generated from :class:`pcapkit.vendor.radius.arap_zone_access.ARAPZoneAccess`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ARAPZoneAccess']


class ARAPZoneAccess(EnumRegistry, IntEnum):
    """[ARAPZoneAccess] Values for RADIUS Attribute 72, ARAP-Zone-Access"""

    #: Only allow access to default zone [:rfc:`2869`]
    Only_allow_access_to_default_zone = 1

    #: Use zone filter inclusively [:rfc:`2869`]
    Use_zone_filter_inclusively = 2

    #: Not used [:rfc:`2869`]
    Not_used = 3

    #: Use zone filter exclusively [:rfc:`2869`]
    Use_zone_filter_exclusively = 4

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
    def _missing_(cls, value: int) -> ARAPZoneAccess:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
