# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSerPool Policy Types
===========================

.. module:: pcapkit.const.rserpool.policy_type

This module contains the constant enumeration for **RSerPool Policy Types**,
which is automatically generated from :class:`pcapkit.vendor.rserpool.policy_type.PolicyType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PolicyType']


class PolicyType(EnumRegistry, IntEnum):
    """[PolicyType] RSerPool Policy Types"""

    #: Reserved [:rfc:`5356`]
    Reserved_0x00000000 = 0x00000000

    #: Round Robin [:rfc:`5356`]
    Round_Robin = 0x00000001

    #: Weighted Round Robin [:rfc:`5356`]
    Weighted_Round_Robin = 0x00000002

    #: Random [:rfc:`5356`]
    Random = 0x00000003

    #: Weighted Random [:rfc:`5356`]
    Weighted_Random = 0x00000004

    #: Priority [:rfc:`5356`]
    Priority = 0x00000005

    #: Reserved [:rfc:`5356`]
    Reserved_0x40000000 = 0x40000000

    #: Least Used [:rfc:`5356`]
    Least_Used = 0x40000001

    #: Least Used with Degradation [:rfc:`5356`]
    Least_Used_with_Degradation = 0x40000002

    #: Priority Least Used [:rfc:`5356`]
    Priority_Least_Used = 0x40000003

    #: Randomized Least Used [:rfc:`5356`]
    Randomized_Least_Used = 0x40000004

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
        if not (isinstance(value, int) and 0x00000000 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> PolicyType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00000000 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x00000006 <= value <= 0x3FFFFFFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x40000005 <= value <= 0x7FFFFFFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x80000000 <= value <= 0xFFFFFFFF:
            #: Reserved for Private Use [:rfc:`5356`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
