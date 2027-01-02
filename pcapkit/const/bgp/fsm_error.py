# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP Finite State Machine Error Subcodes
=============================================

.. module:: pcapkit.const.bgp.fsm_error

This module contains the constant enumeration for **BGP Finite State Machine Error Subcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgp.fsm_error.FSMError`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['FSMError']


class FSMError(EnumRegistry, IntEnum):
    """[FSMError] BGP Finite State Machine Error Subcodes"""

    #: Unspecified Error [:rfc:`6608`]
    Unspecified_Error = 0

    #: Receive Unexpected Message in OpenSent State [:rfc:`6608`]
    Receive_Unexpected_Message_in_OpenSent_State = 1

    #: Receive Unexpected Message in OpenConfirm State [:rfc:`6608`]
    Receive_Unexpected_Message_in_OpenConfirm_State = 2

    #: Receive Unexpected Message in Established State [:rfc:`6608`]
    Receive_Unexpected_Message_in_Established_State = 3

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
    def _missing_(cls, value: int) -> FSMError:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 4 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
