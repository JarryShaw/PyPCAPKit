# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 28 Diff-Serv-aware TE Error
==================================================

.. module:: pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 28 Diff-Serv-aware TE Error**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['DiffServAwareTEErrorSubCode']


class DiffServAwareTEErrorSubCode(EnumRegistry, IntEnum):
    """[DiffServAwareTEErrorSubCode] RSVP Sub-Codes - 28 Diff-Serv-aware TE Error"""

    #: Unexpected CLASSTYPE object [:rfc:`4124`]
    Unexpected_CLASSTYPE_object = 1

    #: Unsupported Class-Type [:rfc:`4124`]
    Unsupported_Class_Type = 2

    #: Invalid Class-Type value [:rfc:`4124`]
    Invalid_Class_Type_value = 3

    #: Class-Type and setup priority do       not form a configured TE-Class
    #: [:rfc:`4124`]
    Class_Type_and_setup_priority_do_not_form_a_configured_TE_Class = 4

    #: Class-Type and holding priority        do not form a configured TE-Class
    #: [:rfc:`4124`]
    Class_Type_and_holding_priority_do_not_form_a_configured_TE_Class = 5

    #: Class-Type and setup priority do       not form a configured TE-Class AND
    #: Class-Type and holding priority do not form a configured TE-Class
    #: [:rfc:`4124`]
    Class_Type_and_setup_priority_do_not_form_a_configured_TE_Class_AND_Class_Type_and_holding_priority_do_not_form_a_configured_TE_Class = 6

    #: Inconsistency between signaled         PSC and signaled Class-Type
    #: [:rfc:`4124`]
    Inconsistency_between_signaled_PSC_and_signaled_Class_Type = 7

    #: Inconsistency between signaled         PHBs and signaled Class-Type
    #: [:rfc:`4124`]
    Inconsistency_between_signaled_PHBs_and_signaled_Class_Type = 8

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
    def _missing_(cls, value: int) -> DiffServAwareTEErrorSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
