# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMPv6 P-Field Values
===========================

.. module:: pcapkit.const.icmpv6.p_field

This module contains the constant enumeration for **ICMPv6 P-Field Values**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.p_field.PField`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PField']


class PField(EnumRegistry, IntEnum):
    """[PField] ICMPv6 P-Field Values [:rfc:`9685`]"""

    #: Registration for a Unicast Address [:rfc:`9685`]
    Registration_for_a_Unicast_Address = 0

    #: Registration for a Multicast Address [:rfc:`9685`]
    Registration_for_a_Multicast_Address = 1

    #: Registration for an Anycast Address [:rfc:`9685`]
    Registration_for_an_Anycast_Address = 2

    #: Registration for a Unicast Prefix [:rfc:`9926`]
    Registration_for_a_Unicast_Prefix = 3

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
    def _missing_(cls, value: int) -> PField:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 3):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
