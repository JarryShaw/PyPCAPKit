# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCPv6 Failover Server State
==================================

.. module:: pcapkit.const.dhcpv6.server_state

This module contains the constant enumeration for **DHCPv6 Failover Server State**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.server_state.ServerState`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ServerState']


class ServerState(EnumRegistry, IntEnum):
    """[ServerState] DHCPv6 Failover Server State [:rfc:`8156`]"""

    #: reserved [:rfc:`8156`]
    Reserved_0 = 0

    #: startup state [:rfc:`8156`]
    STARTUP = 1

    #: normal state [:rfc:`8156`]
    NORMAL = 2

    #: communications interrupted [:rfc:`8156`]
    COMMUNICATIONS_INTERRUPTED = 3

    #: partner down [:rfc:`8156`]
    PARTNER_DOWN = 4

    #: synchronizing [:rfc:`8156`]
    POTENTIAL_CONFLICT = 5

    #: recovering bindings from partner [:rfc:`8156`]
    RECOVER = 6

    #: waiting out MCLT after RECOVER [:rfc:`8156`]
    RECOVER_WAIT = 7

    #: interlock state prior to NORMAL [:rfc:`8156`]
    RECOVER_DONE = 8

    #: communications failed during resolution [:rfc:`8156`]
    RESOLUTION_INTERRUPTED = 9

    #: primary resolved its conflicts [:rfc:`8156`]
    CONFLICT_DONE = 10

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
    def _missing_(cls, value: int) -> ServerState:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
