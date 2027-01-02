# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""NTP Control Message Operation Codes
=========================================

.. module:: pcapkit.const.ntp.control_opcode

This module contains the constant enumeration for **NTP Control Message Operation Codes**,
which is automatically generated from :class:`pcapkit.vendor.ntp.control_opcode.ControlOpcode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ControlOpcode']


class ControlOpcode(EnumRegistry, IntEnum):
    """[ControlOpcode] NTP Control Message Operation Codes [:rfc:`9327`]"""

    #: reserved [:rfc:`9327`]
    Reserved_0 = 0

    #: read status command/response [:rfc:`9327`]
    Read_Status = 1

    #: read variables command/response [:rfc:`9327`]
    Read_Variables = 2

    #: write variables command/response [:rfc:`9327`]
    Write_Variables = 3

    #: read clock variables command/response [:rfc:`9327`]
    Read_Clock_Variables = 4

    #: write clock variables command/response [:rfc:`9327`]
    Write_Clock_Variables = 5

    #: set trap address/port command/response [:rfc:`9327`]
    Set_Trap_Address_Port = 6

    #: trap response [:rfc:`9327`]
    Trap_Response = 7

    #: runtime configuration command/response [:rfc:`9327`]
    Runtime_Configuration = 8

    #: export configuration to file command/response [:rfc:`9327`]
    Export_Configuration_to_File = 9

    #: retrieve remote address stats command/response [:rfc:`9327`]
    Retrieve_Remote_Address_Stats = 10

    #: retrieve ordered list command/response [:rfc:`9327`]
    Retrieve_Ordered_List = 11

    #: request client-specific nonce command/response [:rfc:`9327`]
    Request_Client_Specific_Nonce = 12

    #: unset trap address/port command/response [:rfc:`9327`]
    Unset_Trap_Address_Port = 31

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
        if not (isinstance(value, int) and 0 <= value <= 31):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ControlOpcode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 31):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 13 <= value <= 30:
            #: reserved [:rfc:`9327`]
            return cls._unregistered_member(value, 'Reserved')
        return super()._missing_(value)
