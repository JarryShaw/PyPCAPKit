# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Address Registration Option Status Values
===============================================

.. module:: pcapkit.const.icmpv6.aro_status

This module contains the constant enumeration for **Address Registration Option Status Values**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.aro_status.AROStatus`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AROStatus']


class AROStatus(EnumRegistry, IntEnum):
    """[AROStatus] Address Registration Option Status Values [:rfc:`6775`][:rfc:`9010`]"""

    #: Success [:rfc:`6775`]
    Success = 0

    #: Duplicate Address [:rfc:`6775`]
    Duplicate_Address = 1

    #: Neighbor Cache Full [:rfc:`6775`]
    Neighbor_Cache_Full = 2

    #: Moved [:rfc:`8505`]
    Moved = 3

    #: Removed [:rfc:`8505`]
    Removed = 4

    #: Validation Requested [:rfc:`8505`]
    Validation_Requested = 5

    #: Duplicate Source Address [:rfc:`8505`]
    Duplicate_Source_Address = 6

    #: Invalid Source Address [:rfc:`8505`]
    Invalid_Source_Address = 7

    #: Registered Address Topologically Incorrect [:rfc:`8505`]
    Registered_Address_Topologically_Incorrect = 8

    #: 6LBR Registry Saturated [:rfc:`8505`]
    AROStatus_6LBR_Registry_Saturated = 9

    #: Validation Failed [:rfc:`8505`]
    Validation_Failed = 10

    #: Registration Refresh Request [:rfc:`9685`]
    Registration_Refresh_Request = 11

    #: Invalid Registration [:rfc:`9685`]
    Invalid_Registration = 12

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
        if not (isinstance(value, int) and 0 <= value <= 63):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> AROStatus:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 63):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 13 <= value <= 63:
            #: Unassigned [:rfc:`9010`]
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
