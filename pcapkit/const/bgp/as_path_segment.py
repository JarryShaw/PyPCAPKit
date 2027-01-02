# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP AS_PATH Segment Types
===============================

.. module:: pcapkit.const.bgp.as_path_segment

This module contains the constant enumeration for **BGP AS_PATH Segment Types**,
which is automatically generated from :class:`pcapkit.vendor.bgp.as_path_segment.ASPathSegment`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ASPathSegment']


class ASPathSegment(EnumRegistry, IntEnum):
    """[ASPathSegment] BGP AS_PATH Segment Types [RFC 4271; RFC 5065]"""

    #: AS_SET, an unordered set of ASes a route in the UPDATE message has traversed
    #: [:rfc:`4271`]
    AS_SET = 1

    #: AS_SEQUENCE, an ordered set of ASes a route in the UPDATE message has
    #: traversed [:rfc:`4271`]
    AS_SEQUENCE = 2

    #: AS_CONFED_SEQUENCE, an ordered set of Member AS Numbers in the local
    #: confederation that the UPDATE message has traversed [:rfc:`5065`]
    AS_CONFED_SEQUENCE = 3

    #: AS_CONFED_SET, an unordered set of Member AS Numbers in the local
    #: confederation that the UPDATE message has traversed [:rfc:`5065`]
    AS_CONFED_SET = 4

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
    def _missing_(cls, value: int) -> ASPathSegment:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: unrecognized, which makes the AS_PATH malformed [:rfc:`7606`]
        return cls._unregistered_member(value, 'Unassigned')
