# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Experimental Mobility Protocol Subtypes
=============================================

.. module:: pcapkit.const.icmp.mobility_subtype

This module contains the constant enumeration for **Experimental Mobility Protocol Subtypes**,
which is automatically generated from :class:`pcapkit.vendor.icmp.mobility_subtype.MobilitySubtype`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MobilitySubtype']


class MobilitySubtype(EnumRegistry, IntEnum):
    """[MobilitySubtype] Experimental Mobility Protocol Subtypes [:rfc:`4065`]"""

    #: CARD [:rfc:`4066`]
    CARD = 0

    #: CXTP [:rfc:`4067`]
    CXTP = 1

    #: RtSolPr [:rfc:`4068`]
    RtSolPr = 2

    #: PrRtAdv [:rfc:`4068`]
    PrRtAdv = 3

    #: HI [:rfc:`4068`]
    HI = 4

    #: HAck [:rfc:`4068`]
    HAck = 5

    #: RtSolPr for IPv4 [:rfc:`4988`]
    RtSolPr_for_IPv4 = 6

    #: PrRtAdv for IPv4 [:rfc:`4988`]
    PrRtAdv_for_IPv4 = 7

    #: HI for IPv4 [:rfc:`4988`]
    HI_for_IPv4 = 8

    #: HAck for IPv4 [:rfc:`4988`]
    HAck_for_IPv4 = 9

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
    def _missing_(cls, value: int) -> MobilitySubtype:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: Unassigned [:rfc:`4065#section-8`]
        return cls._unregistered_member(value, 'Unassigned')
