# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MQTT Connect Return Codes
===============================

.. module:: pcapkit.const.mqtt.connect_return_code

This module contains the constant enumeration for **MQTT Connect Return Codes**,
which is automatically generated from :class:`pcapkit.vendor.mqtt.connect_return_code.ConnectReturnCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ConnectReturnCode']


class ConnectReturnCode(EnumRegistry, IntEnum):
    """[ConnectReturnCode] MQTT Connect Return Codes [MQTT 3.1.1]"""

    #: connection accepted [MQTT 3.1.1]
    Connection_Accepted = 0

    #: connection refused, unacceptable protocol version [MQTT 3.1.1]
    Unacceptable_Protocol_Version = 1

    #: connection refused, identifier rejected [MQTT 3.1.1]
    Identifier_Rejected = 2

    #: connection refused, server unavailable [MQTT 3.1.1]
    Server_Unavailable = 3

    #: connection refused, bad user name or password [MQTT 3.1.1]
    Bad_User_Name_or_Password = 4

    #: connection refused, not authorized [MQTT 3.1.1]
    Not_Authorized = 5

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
    def _missing_(cls, value: int) -> ConnectReturnCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: reserved for future use [MQTT 3.1.1]
        return cls._unregistered_member(value, 'Reserved')
