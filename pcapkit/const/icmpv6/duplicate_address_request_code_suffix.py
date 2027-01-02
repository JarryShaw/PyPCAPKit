# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMPv6 Duplicate Address Request Code Suffixes
====================================================

.. module:: pcapkit.const.icmpv6.duplicate_address_request_code_suffix

This module contains the constant enumeration for **ICMPv6 Duplicate Address Request Code Suffixes**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.duplicate_address_request_code_suffix.DuplicateAddressRequestCodeSuffix`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['DuplicateAddressRequestCodeSuffix']


class DuplicateAddressRequestCodeSuffix(EnumRegistry, IntEnum):
    """[DuplicateAddressRequestCodeSuffix] ICMPv6 Duplicate Address Request Code Suffixes [:rfc:`8505`]"""

    #: DAR message [:rfc:`6775`]
    DAR_message = 0

    #: EDAR message with 64-bit ROVR field [:rfc:`8505`]
    EDAR_message_with_64_bit_ROVR_field = 1

    #: EDAR message with 128-bit ROVR field [:rfc:`8505`]
    EDAR_message_with_128_bit_ROVR_field = 2

    #: EDAR message with 192-bit ROVR field [:rfc:`8505`]
    EDAR_message_with_192_bit_ROVR_field = 3

    #: EDAR message with 256-bit ROVR field [:rfc:`8505`]
    EDAR_message_with_256_bit_ROVR_field = 4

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
        if not (isinstance(value, int) and 0 <= value <= 15):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> DuplicateAddressRequestCodeSuffix:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 15):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 5 <= value <= 15:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
