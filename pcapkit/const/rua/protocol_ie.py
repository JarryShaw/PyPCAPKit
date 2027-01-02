# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""RUA protocol IE identifiers, 3GPP TS 25.468.
==================================================

.. module:: pcapkit.const.rua.protocol_ie

This module contains the constant enumeration for **RUA protocol IE identifiers, 3GPP TS 25.468.**,
which is automatically generated from :class:`pcapkit.vendor.rua.protocol_ie.ProtocolIE`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ProtocolIE']


class ProtocolIE(EnumRegistry, IntEnum):
    """[ProtocolIE] RUA protocol IE identifiers, 3GPP TS 25.468."""

    Cause = 1

    CriticalityDiagnostics = 2

    Context_ID = 3

    RANAP_Message = 4

    IntraDomainNasNodeSelector = 5

    Establishment_Cause = 6

    CN_DomainIndicator = 7

    CSGMembershipStatus = 9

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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ProtocolIE:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
