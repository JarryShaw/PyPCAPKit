# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMPv6 Node Information Qtypes
====================================

.. module:: pcapkit.const.icmpv6.qtype

This module contains the constant enumeration for **ICMPv6 Node Information Qtypes**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.qtype.Qtype`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Qtype']


class Qtype(EnumRegistry, IntEnum):
    """[Qtype] ICMPv6 Node Information Qtypes [:rfc:`4620`]"""

    #: NOOP [:rfc:`4620`]
    NOOP = 0

    #: Unused [:rfc:`4620`]
    Unused = 1

    #: Node Name [:rfc:`4620`]
    Node_Name = 2

    #: Node Addresses [:rfc:`4620`]
    Node_Addresses = 3

    #: IPv4 Addresses [:rfc:`4620`]
    IPv4_Addresses = 4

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
    def _missing_(cls, value: int) -> Qtype:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 5 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        #: Unassigned, past IANA's listing [:rfc:`4620#section-4`]
        return cls._unregistered_member(value, 'Unassigned')
