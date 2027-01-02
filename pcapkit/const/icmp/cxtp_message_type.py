# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""CXTP Message Types
========================

.. module:: pcapkit.const.icmp.cxtp_message_type

This module contains the constant enumeration for **CXTP Message Types**,
which is automatically generated from :class:`pcapkit.vendor.icmp.cxtp_message_type.CXTPMessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['CXTPMessageType']


class CXTPMessageType(EnumRegistry, IntEnum):
    """[CXTPMessageType] CXTP Message Types [:rfc:`4067`]"""

    #: Context Transfer Activate Request [:rfc:`4067#section-2.5.1`]
    CTAR = 1

    #: Context Transfer Activate Acknowledge [:rfc:`4067#section-2.5.2`]
    CTAA = 2

    #: Context Transfer Data [:rfc:`4067#section-2.5.3`]
    CTD = 3

    #: Predictive Context Transfer Data [:rfc:`4067#section-2.5.3`]
    PCTD = 4

    #: Context Transfer Data Reply [:rfc:`4067#section-2.5.4`]
    CTDR = 5

    #: Context Transfer Cancel [:rfc:`4067#section-2.5.5`]
    CTC = 6

    #: Context Transfer Request [:rfc:`4067#section-2.5.6`]
    CTREQ = 7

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
        if not (isinstance(value, int) and 0 <= value <= 0x1F):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> CXTPMessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0x1F):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
