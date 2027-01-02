# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Integrated Services Service Names
=======================================

.. module:: pcapkit.const.rsvp.intserv_service

This module contains the constant enumeration for **Integrated Services Service Names**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.intserv_service.IntServService`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['IntServService']


class IntServService(EnumRegistry, IntEnum):
    """[IntServService] Integrated Services Service Names"""

    #: (Unused to allow the direct mapping of         parameter names to MIB object
    #: names) [:rfc:`2216`]
    Unused = 0

    #: Generic [:rfc:`2215`]
    Generic = 1

    #: Guaranteed service [:rfc:`2212`]
    Guaranteed_service = 2

    #: Controlled-load service [:rfc:`2211`]
    Controlled_load_service = 5

    #: Reserved for future expansion [:rfc:`2216`]
    Reserved_for_future_expansion = 255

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
    def _missing_(cls, value: int) -> IntServService:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 4:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 6 <= value <= 127:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 128 <= value <= 254:
            #: Experimental or private services [:rfc:`2216`]
            return cls._unregistered_member(value, 'Experimental_or_private_services')
        return super()._missing_(value)
