# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""UDP Experimental Option Experiment Identifiers
====================================================

.. module:: pcapkit.const.udp.exid

This module contains the constant enumeration for **UDP Experimental Option Experiment Identifiers**,
which is automatically generated from :class:`pcapkit.vendor.udp.exid.ExID`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExID']


class ExID(EnumRegistry, IntEnum):
    """[ExID] UDP Experimental Option Experiment Identifiers [:rfc:`9868`]"""

    #: SIO LOCAL-ID [draft-cmcc-tcp-sro-03][:rfc:`9868`]
    SIO_LOCAL_ID = 0x00D1

    #: SIO PEER-ID [draft-cmcc-tcp-sro-03][:rfc:`9868`]
    SIO_PEER_ID = 0x00D2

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ExID:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
