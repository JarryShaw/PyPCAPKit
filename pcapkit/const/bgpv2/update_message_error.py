# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP-2 UPDATE Message Error Subcodes
=========================================

.. module:: pcapkit.const.bgpv2.update_message_error

This module contains the constant enumeration for **BGP-2 UPDATE Message Error Subcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgpv2.update_message_error.UpdateMessageError`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['UpdateMessageError']


class UpdateMessageError(EnumRegistry, IntEnum):
    """[UpdateMessageError] BGP-2 UPDATE Message Error Subcodes [RFC 1163]"""

    #: Unspecific [:rfc:`1163`] [:rfc:`1267`]
    Unspecific = 0

    #: Malformed Attribute List [:rfc:`1163`] [:rfc:`1267`]
    Malformed_Attribute_List = 1

    #: Unrecognized Well-known Attribute [:rfc:`1163`] [:rfc:`1267`]
    Unrecognized_Well_known_Attribute = 2

    #: Missing Well-known Attribute [:rfc:`1163`] [:rfc:`1267`]
    Missing_Well_known_Attribute = 3

    #: Attribute Flags Error [:rfc:`1163`] [:rfc:`1267`]
    Attribute_Flags_Error = 4

    #: Attribute Length Error [:rfc:`1163`] [:rfc:`1267`]
    Attribute_Length_Error = 5

    #: Invalid ORIGIN Attribute [:rfc:`1163`] [:rfc:`1267`]
    Invalid_ORIGIN_Attribute = 6

    #: AS Routing Loop [:rfc:`1163`] [:rfc:`1267`]
    AS_Routing_Loop = 7

    #: Invalid NEXT_HOP Attribute [:rfc:`1163`] [:rfc:`1267`]
    Invalid_NEXT_HOP_Attribute = 8

    #: Optional Attribute Error [:rfc:`1163`] [:rfc:`1267`]
    Optional_Attribute_Error = 9

    #: Invalid Network Field [:rfc:`1163`] [:rfc:`1267`]
    Invalid_Network_Field = 10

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
    def _missing_(cls, value: int) -> UpdateMessageError:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: undefined, which the receiver logs [:rfc:`1163#section-6.4`]
        return cls._unregistered_member(value, 'Unassigned')
