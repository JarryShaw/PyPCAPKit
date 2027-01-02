# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""NTP Leap Indicator
========================

.. module:: pcapkit.const.ntp.leap_indicator

This module contains the constant enumeration for **NTP Leap Indicator**,
which is automatically generated from :class:`pcapkit.vendor.ntp.leap_indicator.LeapIndicator`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['LeapIndicator']


class LeapIndicator(EnumRegistry, IntEnum):
    """[LeapIndicator] NTP Leap Indicator [:rfc:`5905`]"""

    #: no warning [:rfc:`5905`]
    No_Warning = 0

    #: last minute of the day has 61 seconds [:rfc:`5905`]
    Last_Minute_Has_61_Seconds = 1

    #: last minute of the day has 59 seconds [:rfc:`5905`]
    Last_Minute_Has_59_Seconds = 2

    #: unknown (clock unsynchronized) [:rfc:`5905`]
    Unknown = 3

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
        if not (isinstance(value, int) and 0 <= value <= 3):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> LeapIndicator:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 3):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
