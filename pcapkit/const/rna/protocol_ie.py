# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""RNA protocol IE identifiers, 3GPP TS 25.471.
==================================================

.. module:: pcapkit.const.rna.protocol_ie

This module contains the constant enumeration for **RNA protocol IE identifiers, 3GPP TS 25.471.**,
which is automatically generated from :class:`pcapkit.vendor.rna.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] RNA protocol IE identifiers, 3GPP TS 25.471."""

    Cause = 1

    CriticalityDiagnostics = 2

    RNSAP_Message = 3

    BackoffTimer = 4

    Senders_HNB_RNL_ID = 5

    Receivers_HNB_RNL_ID = 6

    Iurh_Signalling_Context_ID = 7

    HNB_RNL_ID = 8

    HNB_Cell_Identifier = 9

    GlobalRNC_ID = 10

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
