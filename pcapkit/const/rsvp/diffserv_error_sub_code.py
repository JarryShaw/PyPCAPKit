# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 27 Diffserv Error
========================================

.. module:: pcapkit.const.rsvp.diffserv_error_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 27 Diffserv Error**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.diffserv_error_sub_code.DiffservErrorSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['DiffservErrorSubCode']


class DiffservErrorSubCode(EnumRegistry, IntEnum):
    """[DiffservErrorSubCode] RSVP Sub-Codes - 27 Diffserv Error"""

    #: Unexpected DIFFSERV object [:rfc:`3270`]
    Unexpected_DIFFSERV_object = 1

    #: Unsupported PHB [:rfc:`3270`]
    Unsupported_PHB = 2

    #: Invalid EXP<-->PHB mapping [:rfc:`3270`]
    Invalid_EXP_PHB_mapping = 3

    #: Unsupported PSC [:rfc:`3270`]
    Unsupported_PSC = 4

    #: Per-LSP context allocation failure [:rfc:`3270`]
    Per_LSP_context_allocation_failure = 5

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
    def _missing_(cls, value: int) -> DiffservErrorSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
