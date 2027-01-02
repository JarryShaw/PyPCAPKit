# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""HNBAP elementary procedure codes, 3GPP TS 25.469.
=======================================================

.. module:: pcapkit.const.hnbap.procedure_code

This module contains the constant enumeration for **HNBAP elementary procedure codes, 3GPP TS 25.469.**,
which is automatically generated from :class:`pcapkit.vendor.hnbap.procedure_code.ProcedureCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ProcedureCode']


class ProcedureCode(EnumRegistry, IntEnum):
    """[ProcedureCode] HNBAP elementary procedure codes, 3GPP TS 25.469."""

    HNBRegister = 1

    HNBDe_Register = 2

    UERegister = 3

    UEDe_Register = 4

    ErrorIndication = 5

    privateMessage = 6

    CSGMembershipUpdate = 7

    TNLUpdate = 9

    HNBConfigTransfer = 10

    RelocationComplete = 11

    U_RNTIQuery = 14

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`).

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
    def _missing_(cls, value: int) -> ProcedureCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
