# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 7, Framed-Protocol
====================================================

.. module:: pcapkit.const.radius.framed_protocol

This module contains the constant enumeration for **Values for RADIUS Attribute 7, Framed-Protocol**,
which is automatically generated from :class:`pcapkit.vendor.radius.framed_protocol.FramedProtocol`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['FramedProtocol']


class FramedProtocol(EnumRegistry, IntEnum):
    """[FramedProtocol] Values for RADIUS Attribute 7, Framed-Protocol"""

    #: PPP
    PPP = 1

    #: SLIP
    SLIP = 2

    #: AppleTalk Remote Access Protocol (ARAP)
    AppleTalk_Remote_Access_Protocol = 3

    #: Gandalf proprietary SingleLink/MultiLink protocol
    Gandalf_proprietary_SingleLink_MultiLink_protocol = 4

    #: Xylogics proprietary IPX/SLIP
    Xylogics_proprietary_IPX_SLIP = 5

    #: X.75 Synchronous
    X_75_Synchronous = 6

    #: GPRS PDP Context [Jeff Moore]
    GPRS_PDP_Context = 7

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> FramedProtocol:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
