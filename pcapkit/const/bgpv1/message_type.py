# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP-1 Message Types
=========================

.. module:: pcapkit.const.bgpv1.message_type

This module contains the constant enumeration for **BGP-1 Message Types**,
which is automatically generated from :class:`pcapkit.vendor.bgpv1.message_type.MessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MessageType']


class MessageType(EnumRegistry, IntEnum):
    """[MessageType] BGP-1 Message Types [RFC 1105]"""

    #: OPEN [:rfc:`1105`]
    OPEN = 1

    #: UPDATE [:rfc:`1105`]
    UPDATE = 2

    #: NOTIFICATION [:rfc:`1105`]
    NOTIFICATION = 3

    #: KEEPALIVE [:rfc:`1105`]
    KEEPALIVE = 4

    #: OPEN CONFIRM [:rfc:`1105`]
    OPEN_CONFIRM = 5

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
    def _missing_(cls, value: int) -> MessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: undefined, which is a bad type code [:rfc:`1105#section-3.1`]
        return cls._unregistered_member(value, 'Unassigned')
