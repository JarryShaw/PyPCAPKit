# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Interface Identification Object Sub-types
===============================================

.. module:: pcapkit.const.icmp.interface_identification_subtype

This module contains the constant enumeration for **Interface Identification Object Sub-types**,
which is automatically generated from :class:`pcapkit.vendor.icmp.interface_identification_subtype.InterfaceIdentificationSubtype`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['InterfaceIdentificationSubtype']


class InterfaceIdentificationSubtype(EnumRegistry, IntEnum):
    """[InterfaceIdentificationSubtype] Interface Identification Object Sub-types [:rfc:`8335`]"""

    #: Reserved [:rfc:`8335`]
    Reserved_0 = 0

    #: Identifies Interface By Name [:rfc:`8335`]
    Identifies_Interface_By_Name = 1

    #: Identifies Interface By Index [:rfc:`8335`]
    Identifies_Interface_By_Index = 2

    #: Identifies Interface By Address [:rfc:`8335`]
    Identifies_Interface_By_Address = 3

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
    def _missing_(cls, value: int) -> InterfaceIdentificationSubtype:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 4 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
