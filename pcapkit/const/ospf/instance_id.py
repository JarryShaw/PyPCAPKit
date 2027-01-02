# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""OSPFv2 Instance IDs
=========================

.. module:: pcapkit.const.ospf.instance_id

This module contains the constant enumeration for **OSPFv2 Instance IDs**,
which is automatically generated from :class:`pcapkit.vendor.ospf.instance_id.InstanceID`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['InstanceID']


class InstanceID(EnumRegistry, IntEnum):
    """[InstanceID] OSPFv2 Instance IDs"""

    #: Base IPv4 Unicast Instance [:rfc:`6549`]
    Base_IPv4_Unicast_Instance = 0

    #: Base IPv4 Multicast Instance [:rfc:`6549`]
    Base_IPv4_Multicast_Instance = 1

    #: Base IPv4 In-band Management Instance [:rfc:`6549`]
    Base_IPv4_In_band_Management_Instance = 2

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
    def _missing_(cls, value: int) -> InstanceID:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 127:
            #: Private Use [:rfc:`6549`]
            return cls._unregistered_member(value, 'Private_Use')
        if 128 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
