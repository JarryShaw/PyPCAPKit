# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""L2-Specific Sublayer Type
===============================

.. module:: pcapkit.const.l2tp.sublayer_type

This module contains the constant enumeration for **L2-Specific Sublayer Type**,
which is automatically generated from :class:`pcapkit.vendor.l2tp.sublayer_type.SublayerType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SublayerType']


class SublayerType(EnumRegistry, IntEnum):
    """[SublayerType] L2-Specific Sublayer Type"""

    #: No L2-Specific Sublayer [:rfc:`3931`]
    No_L2_Specific_Sublayer = 0

    #: Default L2-Specific Sublayer present [:rfc:`3931`]
    Default_L2_Specific_Sublayer_present = 1

    #: ATM-Specific Sublayer present [:rfc:`4454`]
    ATM_Specific_Sublayer_present = 2

    #: MPT-Specific Sublayer ["Data-Over-Cable Service Interface Specifications:
    #: Downstream External PHY Interface Specification CM-SP-DEPI-I01-050805",
    #: DOCSIS, August 2005]
    MPT_Specific_Sublayer = 3

    #: PSP-Specific Sublayer ["Data-Over-Cable Service Interface Specifications:
    #: Downstream External PHY Interface Specification CM-SP-DEPI-I01-050805",
    #: DOCSIS, August 2005]
    PSP_Specific_Sublayer = 4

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
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> SublayerType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
