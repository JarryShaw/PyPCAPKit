# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP Route Refresh Subcodes
================================

.. module:: pcapkit.const.bgp.route_refresh_subtype

This module contains the constant enumeration for **BGP Route Refresh Subcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgp.route_refresh_subtype.RouteRefreshSubtype`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['RouteRefreshSubtype']


class RouteRefreshSubtype(EnumRegistry, IntEnum):
    """[RouteRefreshSubtype] BGP Route Refresh Subcodes"""

    #: Route-Refresh [:rfc:`2918`][:rfc:`5291`]
    Route_Refresh = 0

    #: BoRR [:rfc:`7313`]
    BoRR = 1

    #: EoRR [:rfc:`7313`]
    EoRR = 2

    #: Reserved [:rfc:`7313`]
    Reserved_255 = 255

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
    def _missing_(cls, value: int) -> RouteRefreshSubtype:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
