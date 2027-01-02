# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP-2 Path Attributes
===========================

.. module:: pcapkit.const.bgpv2.path_attribute

This module contains the constant enumeration for **BGP-2 Path Attributes**,
which is automatically generated from :class:`pcapkit.vendor.bgpv2.path_attribute.PathAttribute`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PathAttribute']


class PathAttribute(EnumRegistry, IntEnum):
    """[PathAttribute] BGP-2 Path Attributes [RFC 1163]"""

    #: ORIGIN [:rfc:`1163`] [:rfc:`1267`]
    ORIGIN = 1

    #: AS_PATH [:rfc:`1163`] [:rfc:`1267`]
    AS_PATH = 2

    #: NEXT_HOP [:rfc:`1163`] [:rfc:`1267`]
    NEXT_HOP = 3

    #: UNREACHABLE [:rfc:`1163`] [:rfc:`1267`]
    UNREACHABLE = 4

    #: INTER-AS METRIC [:rfc:`1163`] [:rfc:`1267`]
    INTER_AS_METRIC = 5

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
    def _missing_(cls, value: int) -> PathAttribute:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: undefined, which an UPDATE may carry as an optional attribute [:rfc:`1163#section-5`]
        return cls._unregistered_member(value, 'Unassigned')
