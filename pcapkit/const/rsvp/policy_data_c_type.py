# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Class Types or C-Types - 14 POLICY_DATA
==================================================

.. module:: pcapkit.const.rsvp.policy_data_c_type

This module contains the constant enumeration for **RSVP Class Types or C-Types - 14 POLICY_DATA**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.policy_data_c_type.PolicyDataCType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PolicyDataCType']


class PolicyDataCType(EnumRegistry, IntEnum):
    """[PolicyDataCType] RSVP Class Types or C-Types - 14 POLICY_DATA"""

    #: Type 1 policy data [:rfc:`2205`]
    Type_1_policy_data = 1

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
    def _missing_(cls, value: int) -> PolicyDataCType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
