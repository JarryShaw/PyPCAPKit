# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""L2F Protocol Types
========================

.. module:: pcapkit.const.l2f.protocol

This module contains the constant enumeration for **L2F Protocol Types**,
which is automatically generated from :class:`pcapkit.vendor.l2f.protocol.Protocol`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Protocol']


class Protocol(EnumRegistry, IntEnum):
    """[Protocol] L2F Protocol Types [:rfc:`2341`]"""

    #: Illegal [:rfc:`2341`]
    L2F_ILLEGAL = 0x00

    #: L2F management packets [:rfc:`2341`]
    L2F_PROTO = 0x01

    #: PPP tunneled inside L2F [:rfc:`2341`]
    L2F_PPP = 0x02

    #: SLIP tunneled inside L2F [:rfc:`2341`]
    L2F_SLIP = 0x03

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
    def _missing_(cls, value: int) -> Protocol:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
