# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 39 VCAT Call Management
==============================================

.. module:: pcapkit.const.rsvp.vcat_call_management_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 39 VCAT Call Management**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['VCATCallManagementSubCode']


class VCATCallManagementSubCode(EnumRegistry, IntEnum):
    """[VCATCallManagementSubCode] RSVP Sub-Codes - 39 VCAT Call Management"""

    #: Unassigned
    Unassigned_0 = 0

    #: VCG signal type not supported [:rfc:`6344`]
    VCG_signal_type_not_supported = 1

    #: LCAS option not supported [:rfc:`6344`]
    LCAS_option_not_supported = 2

    #: Max number of VCGs exceeded [:rfc:`6344`]
    Max_number_of_VCGs_exceeded = 3

    #: Max number of VCG members exceeded [:rfc:`6344`]
    Max_number_of_VCG_members_exceeded = 4

    #: LSP Type incompatible with VCAT call [:rfc:`6344`]
    LSP_Type_incompatible_with_VCAT_call = 5

    #: Unknown LCR (LCAS required) value [:rfc:`6344`]
    Unknown_LCR_value = 6

    #: Unknown or unsupported ACTION [:rfc:`6344`]
    Unknown_or_unsupported_ACTION = 7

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
    def _missing_(cls, value: int) -> VCATCallManagementSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 8 <= value <= 65535:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return cls._unregistered_member(value, 'Unassigned')
