# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Traffic Selector Format
=============================

.. module:: pcapkit.const.mh.traffic_selector

This module contains the constant enumeration for **Traffic Selector Format**,
which is automatically generated from :class:`pcapkit.vendor.mh.traffic_selector.TrafficSelector`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['TrafficSelector']


class TrafficSelector(EnumRegistry, IntEnum):
    """[TrafficSelector] Traffic Selector Format"""

    #: Reserved [:rfc:`6089`]
    Reserved_0 = 0

    #: IPv4 Binary Traffic Selector [:rfc:`6088`]
    IPv4_Binary_Traffic_Selector = 1

    #: IPv6 Binary Traffic Selector [:rfc:`6088`]
    IPv6_Binary_Traffic_Selector = 2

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
    def _missing_(cls, value: int) -> TrafficSelector:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 250:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 251 <= value <= 255:
            #: Reserved for Experimental Use [:rfc:`6089`]
            return cls._unregistered_member(value, 'Reserved_for_Experimental_Use')
        return super()._missing_(value)
