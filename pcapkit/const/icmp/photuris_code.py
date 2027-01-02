# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMP Photuris Codes
=========================

.. module:: pcapkit.const.icmp.photuris_code

This module contains the constant enumeration for **ICMP Photuris Codes**,
which is automatically generated from :class:`pcapkit.vendor.icmp.photuris_code.PhoturisCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PhoturisCode']


class PhoturisCode(EnumRegistry, IntEnum):
    """[PhoturisCode] ICMP Photuris Codes [:rfc:`2521`]"""

    #: Bad SPI
    Bad_SPI = 0

    #: Authentication Failed
    Authentication_Failed = 1

    #: Decompression Failed
    Decompression_Failed = 2

    #: Decryption Failed
    Decryption_Failed = 3

    #: Need Authentication
    Need_Authentication = 4

    #: Need Authorization
    Need_Authorization = 5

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
    def _missing_(cls, value: int) -> PhoturisCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
