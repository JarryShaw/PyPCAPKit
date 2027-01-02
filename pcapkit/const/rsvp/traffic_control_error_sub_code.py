# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 21 Traffic Control Error
===============================================

.. module:: pcapkit.const.rsvp.traffic_control_error_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 21 Traffic Control Error**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['TrafficControlErrorSubCode']


class TrafficControlErrorSubCode(EnumRegistry, IntEnum):
    """[TrafficControlErrorSubCode] RSVP Sub-Codes - 21 Traffic Control Error"""

    #: Service conflict [:rfc:`2205`]
    Service_conflict = 1

    #: Service unsupported [:rfc:`2205`]
    Service_unsupported = 2

    #: Bad Flowspec value [:rfc:`2205`]
    Bad_Flowspec_value = 3

    #: Bad Tspec value [:rfc:`2205`]
    Bad_Tspec_value = 4

    #: Bad Adspec value [:rfc:`2205`]
    Bad_Adspec_value = 5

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
    def _missing_(cls, value: int) -> TrafficControlErrorSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
