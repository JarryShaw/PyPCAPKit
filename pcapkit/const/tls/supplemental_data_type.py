# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""TLS Supplemental Data Formats
===================================

.. module:: pcapkit.const.tls.supplemental_data_type

This module contains the constant enumeration for **TLS Supplemental Data Formats**,
which is automatically generated from :class:`pcapkit.vendor.tls.supplemental_data_type.SupplementalDataType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SupplementalDataType']


class SupplementalDataType(EnumRegistry, IntEnum):
    """[SupplementalDataType] TLS Supplemental Data Formats"""

    #: user_mapping_data [:rfc:`4681`]
    user_mapping_data = 0

    #: authz_data [:rfc:`5878`]
    authz_data = 16386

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
    def _missing_(cls, value: int) -> SupplementalDataType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 1 <= value <= 16385:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 16387 <= value <= 65279:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 65280 <= value <= 65535:
            #: Reserved for Private Use [:rfc:`4680`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
