# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCPv6 Message Types
==========================

.. module:: pcapkit.const.dhcpv6.message_type

This module contains the constant enumeration for **DHCPv6 Message Types**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.message_type.MessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MessageType']


class MessageType(EnumRegistry, IntEnum):
    """[MessageType] DHCPv6 Message Types"""

    #: Reserved
    Reserved_0 = 0

    #: SOLICIT [:rfc:`9915`]
    SOLICIT = 1

    #: ADVERTISE [:rfc:`9915`]
    ADVERTISE = 2

    #: REQUEST [:rfc:`9915`]
    REQUEST = 3

    #: CONFIRM [:rfc:`9915`]
    CONFIRM = 4

    #: RENEW [:rfc:`9915`]
    RENEW = 5

    #: REBIND [:rfc:`9915`]
    REBIND = 6

    #: REPLY [:rfc:`9915`]
    REPLY = 7

    #: RELEASE [:rfc:`9915`]
    RELEASE = 8

    #: DECLINE [:rfc:`9915`]
    DECLINE = 9

    #: RECONFIGURE [:rfc:`9915`]
    RECONFIGURE = 10

    #: INFORMATION-REQUEST [:rfc:`9915`]
    INFORMATION_REQUEST = 11

    #: RELAY-FORW [:rfc:`9915`]
    RELAY_FORW = 12

    #: RELAY-REPL [:rfc:`9915`]
    RELAY_REPL = 13

    #: LEASEQUERY [:rfc:`5007`]
    LEASEQUERY = 14

    #: LEASEQUERY-REPLY [:rfc:`5007`]
    LEASEQUERY_REPLY = 15

    #: LEASEQUERY-DONE [:rfc:`5460`]
    LEASEQUERY_DONE = 16

    #: LEASEQUERY-DATA [:rfc:`5460`]
    LEASEQUERY_DATA = 17

    #: RECONFIGURE-REQUEST [:rfc:`6977`]
    RECONFIGURE_REQUEST = 18

    #: RECONFIGURE-REPLY [:rfc:`6977`]
    RECONFIGURE_REPLY = 19

    #: DHCPV4-QUERY [:rfc:`7341`]
    DHCPV4_QUERY = 20

    #: DHCPV4-RESPONSE [:rfc:`7341`]
    DHCPV4_RESPONSE = 21

    #: ACTIVELEASEQUERY [:rfc:`7653`]
    ACTIVELEASEQUERY = 22

    #: STARTTLS [:rfc:`7653`]
    STARTTLS = 23

    #: BNDUPD [:rfc:`8156`]
    BNDUPD = 24

    #: BNDREPLY [:rfc:`8156`]
    BNDREPLY = 25

    #: POOLREQ [:rfc:`8156`]
    POOLREQ = 26

    #: POOLRESP [:rfc:`8156`]
    POOLRESP = 27

    #: UPDREQ [:rfc:`8156`]
    UPDREQ = 28

    #: UPDREQALL [:rfc:`8156`]
    UPDREQALL = 29

    #: UPDDONE [:rfc:`8156`]
    UPDDONE = 30

    #: CONNECT [:rfc:`8156`]
    CONNECT = 31

    #: CONNECTREPLY [:rfc:`8156`]
    CONNECTREPLY = 32

    #: DISCONNECT [:rfc:`8156`]
    DISCONNECT = 33

    #: STATE [:rfc:`8156`]
    STATE = 34

    #: CONTACT [:rfc:`8156`]
    CONTACT = 35

    #: ADDR-REG-INFORM [:rfc:`9686`]
    ADDR_REG_INFORM = 36

    #: ADDR-REG-REPLY [:rfc:`9686`]
    ADDR_REG_REPLY = 37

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
    def _missing_(cls, value: int) -> MessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 38 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
