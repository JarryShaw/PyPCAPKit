# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP-1 Update Error Subcodes
=================================

.. module:: pcapkit.const.bgpv1.update_error

This module contains the constant enumeration for **BGP-1 Update Error Subcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgpv1.update_error.UpdateError`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['UpdateError']


class UpdateError(EnumRegistry, IntEnum):
    """[UpdateError] BGP-1 Update Error Subcodes [RFC 1105]"""

    #: invalid AS count [:rfc:`1105`]
    invalid_AS_count = 1

    #: invalid direction code [:rfc:`1105`]
    invalid_direction_code = 2

    #: invalid autonomous system [:rfc:`1105`]
    invalid_autonomous_system = 3

    #: EGP_LINK or INCOMPLETE_LINK link type at other than the end of the AS path
    #: list [:rfc:`1105`]
    EGP_LINK_or_INCOMPLETE_LINK_link_type_at_other_than_the_end_of_the_AS_path_list = 4

    #: routing loop [:rfc:`1105`]
    routing_loop = 5

    #: invalid gateway field [:rfc:`1105`]
    invalid_gateway_field = 6

    #: invalid Net Count field [:rfc:`1105`]
    invalid_Net_Count_field = 7

    #: invalid network field [:rfc:`1105`]
    invalid_network_field = 8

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
    def _missing_(cls, value: int) -> UpdateError:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: undefined, which no update error names [:rfc:`1105#section-3.5`]
        return cls._unregistered_member(value, 'Unassigned')
