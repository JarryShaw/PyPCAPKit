# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MQTT Retain Handling Options
==================================

.. module:: pcapkit.const.mqtt.retain_handling

This module contains the constant enumeration for **MQTT Retain Handling Options**,
which is automatically generated from :class:`pcapkit.vendor.mqtt.retain_handling.RetainHandling`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['RetainHandling']


class RetainHandling(EnumRegistry, IntEnum):
    """[RetainHandling] MQTT Retain Handling Options [MQTT 5.0]"""

    #: send retained messages at the time of the subscribe [MQTT 5.0]
    Send_At_Subscribe = 0

    #: send retained messages at subscribe only if the subscription does not
    #: currently exist [MQTT 5.0]
    Send_At_New_Subscribe = 1

    #: do not send retained messages at the time of the subscribe [MQTT 5.0]
    Do_Not_Send = 2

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
        if not (isinstance(value, int) and 0 <= value <= 3):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> RetainHandling:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 3):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: a protocol error to send [MQTT 5.0]
        return cls._unregistered_member(value, 'Reserved')
