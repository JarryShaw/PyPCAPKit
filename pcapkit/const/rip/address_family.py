# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RIP Address Family Identifiers
====================================

.. module:: pcapkit.const.rip.address_family

This module contains the constant enumeration for **RIP Address Family Identifiers**,
which is automatically generated from :class:`pcapkit.vendor.rip.address_family.AddressFamily`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AddressFamily']


class AddressFamily(EnumRegistry, IntEnum):
    """[AddressFamily] RIP Address Family Identifiers"""

    #: assigned but, unspecified. Associated full route   table exchange
    #: [:rfc:`1058`]
    Unspecified = 0

    #: Unassigned
    Unassigned_1 = 1

    #: IP [:rfc:`1058`]
    IP = 2

    #: Authentication present [:rfc:`1388`]
    Authentication_present = 65535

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
    def _missing_(cls, value: int) -> AddressFamily:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 65534:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
