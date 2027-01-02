# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""XwAP elementary procedure codes, 3GPP TS 36.463.
======================================================

.. module:: pcapkit.const.xwap.procedure_code

This module contains the constant enumeration for **XwAP elementary procedure codes, 3GPP TS 36.463.**,
which is automatically generated from :class:`pcapkit.vendor.xwap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] XwAP elementary procedure codes, 3GPP TS 36.463."""

    xwSetup = 0

    wTConfigurationUpdate = 1

    wTStatusReportingInitiation = 2

    wTStatusReporting = 3

    errorIndication = 4

    reset = 5

    wTAdditionPreparation = 6

    eNBInitiatedWTModification = 7

    wTInitiatedWTModification = 8

    eNBInitiatedWTRelease = 9

    wTInitiatedWTRelease = 10

    wTAssociationConfirmation = 11

    privateMessage = 12

    lWIPAdditionPreparation = 13

    eNBInitiatedLWIPModification = 14

    eNBInitiatedLWIPRelease = 15

    wTInitiatedLWIPRelease = 16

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
