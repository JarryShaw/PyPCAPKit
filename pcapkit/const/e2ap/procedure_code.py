# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""E2AP elementary procedure codes, O-RAN.WG3.E2AP.
======================================================

.. module:: pcapkit.const.e2ap.procedure_code

This module contains the constant enumeration for **E2AP elementary procedure codes, O-RAN.WG3.E2AP.**,
which is automatically generated from :class:`pcapkit.vendor.e2ap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] E2AP elementary procedure codes, O-RAN.WG3.E2AP."""

    E2setup = 1

    ErrorIndication = 2

    Reset = 3

    RICcontrol = 4

    RICindication = 5

    RICserviceQuery = 6

    RICserviceUpdate = 7

    RICsubscription = 8

    RICsubscriptionDelete = 9

    E2nodeConfigurationUpdate = 10

    E2connectionUpdate = 11

    RICsubscriptionDeleteRequired = 12

    E2removal = 13

    RICsubscriptionModification = 14

    RICsubscriptionModificationRequired = 15

    RICquery = 16

    RICsubscriptionAudit = 17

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
