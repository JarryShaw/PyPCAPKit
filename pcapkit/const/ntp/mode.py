# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""NTP Association Modes
===========================

.. module:: pcapkit.const.ntp.mode

This module contains the constant enumeration for **NTP Association Modes**,
which is automatically generated from :class:`pcapkit.vendor.ntp.mode.Mode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Mode']


class Mode(EnumRegistry, IntEnum):
    """[Mode] NTP Association Modes [:rfc:`5905`]"""

    #: reserved [:rfc:`5905`]
    Reserved_0 = 0

    #: symmetric active [:rfc:`5905`]
    Symmetric_Active = 1

    #: symmetric passive [:rfc:`5905`]
    Symmetric_Passive = 2

    #: client [:rfc:`5905`]
    Client = 3

    #: server [:rfc:`5905`]
    Server = 4

    #: broadcast [:rfc:`5905`]
    Broadcast = 5

    #: NTP control message [:rfc:`5905`]
    NTP_Control_Message = 6

    #: reserved for private use [:rfc:`5905`]
    Reserved_for_Private_Use = 7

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
        if not (isinstance(value, int) and 0 <= value <= 7):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Mode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 7):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
