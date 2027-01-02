# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP OPEN Optional Parameter Types
=======================================

.. module:: pcapkit.const.bgp.optional_parameter

This module contains the constant enumeration for **BGP OPEN Optional Parameter Types**,
which is automatically generated from :class:`pcapkit.vendor.bgp.optional_parameter.OptionalParameter`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['OptionalParameter']


class OptionalParameter(EnumRegistry, IntEnum):
    """[OptionalParameter] BGP OPEN Optional Parameter Types"""

    #: Reserved [:rfc:`5492`]
    Reserved_0 = 0

    #: Authentication (deprecated) [:rfc:`4271`][:rfc:`5492`]
    Authentication = 1

    #: Capabilities [:rfc:`5492`]
    Capabilities = 2

    #: Extended Length [:rfc:`9072`]
    Extended_Length = 255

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
    def _missing_(cls, value: int) -> OptionalParameter:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
