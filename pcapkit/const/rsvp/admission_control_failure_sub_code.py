# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 1 Admission Control Failure
==================================================

.. module:: pcapkit.const.rsvp.admission_control_failure_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 1 Admission Control Failure**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AdmissionControlFailureSubCode']


class AdmissionControlFailureSubCode(EnumRegistry, IntEnum):
    """[AdmissionControlFailureSubCode] RSVP Sub-Codes - 1 Admission Control Failure"""

    #: Delay bound cannot be met [:rfc:`2205`]
    Delay_bound_cannot_be_met = 1

    #: Requested bandwidth unavailable [:rfc:`2205`]
    Requested_bandwidth_unavailable = 2

    #: MTU in flowspec larger than              interface MTU [:rfc:`2205`]
    MTU_in_flowspec_larger_than_interface_MTU = 3

    #: LSP Admission Failure [:rfc:`4872`]
    LSP_Admission_Failure = 4

    #: Bad Association Type [:rfc:`4872`]
    Bad_Association_Type = 5

    #: Reverse LSP Failure [:rfc:`7551`]
    Reverse_LSP_Failure = 6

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
    def _missing_(cls, value: int) -> AdmissionControlFailureSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
