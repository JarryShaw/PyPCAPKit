# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RIP Commands
==================

.. module:: pcapkit.const.rip.command

This module contains the constant enumeration for **RIP Commands**,
which is automatically generated from :class:`pcapkit.vendor.rip.command.Command`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Command']


class Command(EnumRegistry, IntEnum):
    """[Command] RIP Commands"""

    #: Invalid
    Invalid = 0

    #: Request [:rfc:`1058`]
    Request = 1

    #: Response [:rfc:`1058`]
    Response = 2

    #: TraceOn [:rfc:`1058`]
    TraceOn = 3

    #: TraceOff [:rfc:`1058`]
    TraceOff = 4

    #: Reserved [:rfc:`1058`]
    Reserved_5 = 5

    #: Triggered Request [:rfc:`1582`]
    Triggered_Request = 6

    #: Triggered Response [:rfc:`1582`]
    Triggered_Response = 7

    #: Triggered Acknowledgement [:rfc:`1582`]
    Triggered_Acknowledgement = 8

    #: Update Request [:rfc:`2091`]
    Update_Request = 9

    #: Update Response [:rfc:`2091`]
    Update_Response = 10

    #: Update Acknowledge [:rfc:`2091`]
    Update_Acknowledge = 11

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
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Command:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 12 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
