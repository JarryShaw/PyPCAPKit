# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""IEEE 802.11 Extension Frame Subtypes
==========================================

.. module:: pcapkit.const.ieee802_11.extension_subtype

This module contains the constant enumeration for **IEEE 802.11 Extension Frame Subtypes**,
which is automatically generated from :class:`pcapkit.vendor.ieee802_11.extension_subtype.ExtensionSubtype`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExtensionSubtype']


class ExtensionSubtype(EnumRegistry, IntEnum):
    """[ExtensionSubtype] IEEE 802.11 Extension Frame Subtypes [:ieee:`802.11-2020`, Table 9-1]"""

    #: DMG Beacon
    DMG_Beacon = 0

    #: S1G Beacon
    S1G_Beacon = 1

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
        if not (isinstance(value, int) and 0b0000 <= value <= 0b1111):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ExtensionSubtype:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0b0000 <= value <= 0b1111):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 2 <= value <= 15:
            #: Reserved
            return cls._unregistered_member(value, 'Reserved')
        return super()._missing_(value)
