# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Interface Information Object Interface Roles
==================================================

.. module:: pcapkit.const.icmp.interface_role

This module contains the constant enumeration for **Interface Information Object Interface Roles**,
which is automatically generated from :class:`pcapkit.vendor.icmp.interface_role.InterfaceRole`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['InterfaceRole']


class InterfaceRole(EnumRegistry, IntEnum):
    """[InterfaceRole] Interface Information Object Interface Roles [:rfc:`5837`]"""

    #: Incoming IP Interface [:rfc:`5837`]
    Incoming_IP_Interface = 0

    #: Sub-IP Component of Incoming IP Interface [:rfc:`5837`]
    Sub_IP_Component_of_Incoming_IP_Interface = 1

    #: Outgoing IP Interface [:rfc:`5837`]
    Outgoing_IP_Interface = 2

    #: IP Next-hop [:rfc:`5837`]
    IP_Next_hop = 3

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
    def _missing_(cls, value: int) -> InterfaceRole:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 3):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
