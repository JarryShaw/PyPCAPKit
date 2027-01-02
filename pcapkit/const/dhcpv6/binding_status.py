# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCPv6 Failover Binding Status
====================================

.. module:: pcapkit.const.dhcpv6.binding_status

This module contains the constant enumeration for **DHCPv6 Failover Binding Status**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.binding_status.BindingStatus`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['BindingStatus']


class BindingStatus(EnumRegistry, IntEnum):
    """[BindingStatus] DHCPv6 Failover Binding Status [:rfc:`8156`]"""

    #: reserved [:rfc:`8156`]
    Reserved_0 = 0

    #: ACTIVE [:rfc:`8156`]
    ACTIVE = 1

    #: EXPIRED [:rfc:`8156`]
    EXPIRED = 2

    #: RELEASED [:rfc:`8156`]
    RELEASED = 3

    #: PENDING-FREE [:rfc:`8156`]
    PENDING_FREE = 4

    #: FREE [:rfc:`8156`]
    FREE = 5

    #: FREE-BACKUP [:rfc:`8156`]
    FREE_BACKUP = 6

    #: ABANDONED [:rfc:`8156`]
    ABANDONED = 7

    #: RESET [:rfc:`8156`]
    RESET = 8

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
    def _missing_(cls, value: int) -> BindingStatus:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
