# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""FMIPv4 New IPv4 Address Option Codes
==========================================

.. module:: pcapkit.const.icmp.fmipv4_address_code

This module contains the constant enumeration for **FMIPv4 New IPv4 Address Option Codes**,
which is automatically generated from :class:`pcapkit.vendor.icmp.fmipv4_address_code.FMIPv4AddressCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['FMIPv4AddressCode']


class FMIPv4AddressCode(EnumRegistry, IntEnum):
    """[FMIPv4AddressCode] FMIPv4 New IPv4 Address Option Codes [:rfc:`4988#section-6.2`]"""

    #: Previous CoA [:rfc:`4988#section-6.2`]
    Previous_CoA = 1

    #: New CoA [:rfc:`4988#section-6.2`]
    New_CoA = 2

    #: NAR's IP Address [:rfc:`4988#section-6.2`]
    NAR_IP_Address = 3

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
    def _missing_(cls, value: int) -> FMIPv4AddressCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
