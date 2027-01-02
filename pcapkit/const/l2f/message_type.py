# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""L2F Management Message Types
==================================

.. module:: pcapkit.const.l2f.message_type

This module contains the constant enumeration for **L2F Management Message Types**,
which is automatically generated from :class:`pcapkit.vendor.l2f.message_type.MessageType`.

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
    """[MessageType] L2F Management Message Types [:rfc:`2341`]"""

    #: Invalid message [:rfc:`2341`]
    Invalid = 0x00

    #: Request configuration [:rfc:`2341`]
    L2F_CONF = 0x01

    #: Accept configuration [:rfc:`2341`]
    L2F_OPEN = 0x02

    #: Request disconnect [:rfc:`2341`]
    L2F_CLOSE = 0x03

    #: Verify presence of peer [:rfc:`2341`]
    L2F_ECHO = 0x04

    #: Respond to L2F_ECHO [:rfc:`2341`]
    L2F_ECHO_RESP = 0x05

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
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> MessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
