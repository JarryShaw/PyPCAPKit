# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Interface Information Object Sub-types
============================================

.. module:: pcapkit.const.icmp.interface_information_subtype

This module contains the constant enumeration for **Interface Information Object Sub-types**,
which is automatically generated from :class:`pcapkit.vendor.icmp.interface_information_subtype.InterfaceInformationSubtype`.

"""

from typing import TYPE_CHECKING

from aenum import IntFlag

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['InterfaceInformationSubtype']


class InterfaceInformationSubtype(EnumRegistry, IntFlag):
    """[InterfaceInformationSubtype] Interface Information Object Sub-types [:rfc:`5837`]"""

    #: Interface Role field [:rfc:`5837`]
    Interface_Role_field = 0b11 << 6

    #: Interface Role field, bit 0 [:rfc:`5837`]
    Interface_Role_field_0 = 1 << 7

    #: Interface Role field, bit 1 [:rfc:`5837`]
    Interface_Role_field_1 = 1 << 6

    #: Unallocated - allocatable with Standards Action [:rfc:`5837`]
    Unallocated_2 = 1 << 5

    #: Unallocated - allocatable with Standards Action [:rfc:`5837`]
    Unallocated_3 = 1 << 4

    #: ifIndex included [:rfc:`5837`]
    ifIndex_included = 1 << 3

    #: IP Address Sub-object included [:rfc:`5837`]
    IP_Address_Sub_object_included = 1 << 2

    #: Name Sub-object included [:rfc:`5837`]
    Name_Sub_object_included = 1 << 1

    #: MTU included [:rfc:`5837`]
    MTU_included = 1 << 0

    @classmethod
    def _validate_value(cls, value: 'Any') -> 'None':
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` refuses exactly the
        values :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuses, in the
        same words (:issue:`1816`).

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
    def _missing_(cls, value: 'int') -> 'InterfaceInformationSubtype':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
