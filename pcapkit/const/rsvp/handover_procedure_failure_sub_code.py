# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 35 Handover Procedure Failure
====================================================

.. module:: pcapkit.const.rsvp.handover_procedure_failure_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 35 Handover Procedure Failure**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['HandoverProcedureFailureSubCode']


class HandoverProcedureFailureSubCode(EnumRegistry, IntEnum):
    """[HandoverProcedureFailureSubCode] RSVP Sub-Codes - 35 Handover Procedure Failure"""

    #: Unassigned
    Unassigned_0 = 0

    #: Cross-connection mismatch [:rfc:`5852`]
    Cross_connection_mismatch = 1

    #: Other failure [:rfc:`5852`]
    Other_failure = 2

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
    def _missing_(cls, value: int) -> HandoverProcedureFailureSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 3 <= value <= 65535:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return cls._unregistered_member(value, 'Unassigned')
