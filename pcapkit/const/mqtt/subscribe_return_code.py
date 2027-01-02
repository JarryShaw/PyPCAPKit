# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MQTT Subscribe Return Codes
=================================

.. module:: pcapkit.const.mqtt.subscribe_return_code

This module contains the constant enumeration for **MQTT Subscribe Return Codes**,
which is automatically generated from :class:`pcapkit.vendor.mqtt.subscribe_return_code.SubscribeReturnCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SubscribeReturnCode']


class SubscribeReturnCode(EnumRegistry, IntEnum):
    """[SubscribeReturnCode] MQTT Subscribe Return Codes [MQTT 3.1.1]"""

    #: success, maximum QoS 0 [MQTT 3.1.1]
    Success_Maximum_QoS_0 = 0x00

    #: success, maximum QoS 1 [MQTT 3.1.1]
    Success_Maximum_QoS_1 = 0x01

    #: success, maximum QoS 2 [MQTT 3.1.1]
    Success_Maximum_QoS_2 = 0x02

    #: failure [MQTT 3.1.1]
    Failure = 0x80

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
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> SubscribeReturnCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: reserved [MQTT 3.1.1]
        return cls._unregistered_member(value, 'Reserved')
