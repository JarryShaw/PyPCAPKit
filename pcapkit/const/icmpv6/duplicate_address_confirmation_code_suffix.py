# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMPv6 Duplicate Address Confirmation Code Suffixes
=========================================================

.. module:: pcapkit.const.icmpv6.duplicate_address_confirmation_code_suffix

This module contains the constant enumeration for **ICMPv6 Duplicate Address Confirmation Code Suffixes**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.duplicate_address_confirmation_code_suffix.DuplicateAddressConfirmationCodeSuffix`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['DuplicateAddressConfirmationCodeSuffix']


class DuplicateAddressConfirmationCodeSuffix(EnumRegistry, IntEnum):
    """[DuplicateAddressConfirmationCodeSuffix] ICMPv6 Duplicate Address Confirmation Code Suffixes [:rfc:`8505`]"""

    #: DAC message [:rfc:`6775`]
    DAC_message = 0

    #: EDAC message with 64-bit ROVR field [:rfc:`8505`]
    EDAC_message_with_64_bit_ROVR_field = 1

    #: EDAC message with 128-bit ROVR field [:rfc:`8505`]
    EDAC_message_with_128_bit_ROVR_field = 2

    #: EDAC message with 192-bit ROVR field [:rfc:`8505`]
    EDAC_message_with_192_bit_ROVR_field = 3

    #: EDAC message with 256-bit ROVR field [:rfc:`8505`]
    EDAC_message_with_256_bit_ROVR_field = 4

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
    def _missing_(cls, value: int) -> DuplicateAddressConfirmationCodeSuffix:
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
