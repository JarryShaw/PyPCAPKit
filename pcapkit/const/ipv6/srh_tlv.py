# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Segment Routing Header TLVs
=================================

.. module:: pcapkit.const.ipv6.srh_tlv

This module contains the constant enumeration for **Segment Routing Header TLVs**,
which is automatically generated from :class:`pcapkit.vendor.ipv6.srh_tlv.SRHTLV`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SRHTLV']


class SRHTLV(EnumRegistry, IntEnum):
    """[SRHTLV] Segment Routing Header TLVs"""

    #: Pad1 TLV [:rfc:`8754`]
    Pad1_TLV = 0

    #: Reserved [:rfc:`8754`]
    Reserved_1 = 1

    #: Reserved [:rfc:`8754`]
    Reserved_2 = 2

    #: Reserved [:rfc:`8754`]
    Reserved_3 = 3

    #: PadN TLV [:rfc:`8754`]
    PadN_TLV = 4

    #: HMAC TLV [:rfc:`8754`]
    HMAC_TLV = 5

    #: Reserved [:rfc:`8754`]
    Reserved_6 = 6

    #: Reserved [:rfc:`8754`]
    Reserved_127 = 127

    #: Reserved [:rfc:`8754`]
    Reserved_255 = 255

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
    def _missing_(cls, value: int) -> SRHTLV:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 7 <= value <= 123:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 124 <= value <= 126:
            #: Experimentation and Test [:rfc:`8754`]
            return cls._unregistered_member(value, 'Experimentation_and_Test')
        if 128 <= value <= 251:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 252 <= value <= 254:
            #: Experimentation and Test [:rfc:`8754`]
            return cls._unregistered_member(value, 'Experimentation_and_Test')
        return super()._missing_(value)
