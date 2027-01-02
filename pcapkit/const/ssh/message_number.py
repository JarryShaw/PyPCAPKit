# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""SSH Message Numbers
=========================

.. module:: pcapkit.const.ssh.message_number

This module contains the constant enumeration for **SSH Message Numbers**,
which is automatically generated from :class:`pcapkit.vendor.ssh.message_number.MessageNumber`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MessageNumber']


class MessageNumber(EnumRegistry, IntEnum):
    """[MessageNumber] SSH Message Numbers"""

    #: Reserved
    Reserved_0 = 0

    #: SSH_MSG_DISCONNECT [:rfc:`4253`]
    SSH_MSG_DISCONNECT = 1

    #: SSH_MSG_IGNORE [:rfc:`4253`]
    SSH_MSG_IGNORE = 2

    #: SSH_MSG_UNIMPLEMENTED [:rfc:`4253`]
    SSH_MSG_UNIMPLEMENTED = 3

    #: SSH_MSG_DEBUG [:rfc:`4253`]
    SSH_MSG_DEBUG = 4

    #: SSH_MSG_SERVICE_REQUEST [:rfc:`4253`]
    SSH_MSG_SERVICE_REQUEST = 5

    #: SSH_MSG_SERVICE_ACCEPT [:rfc:`4253`]
    SSH_MSG_SERVICE_ACCEPT = 6

    #: SSH_MSG_EXT_INFO [:rfc:`8308`]
    SSH_MSG_EXT_INFO = 7

    #: SSH_MSG_NEWCOMPRESS [:rfc:`8308`]
    SSH_MSG_NEWCOMPRESS = 8

    #: SSH_MSG_KEXINIT [:rfc:`4253`]
    SSH_MSG_KEXINIT = 20

    #: SSH_MSG_NEWKEYS [:rfc:`4253`]
    SSH_MSG_NEWKEYS = 21

    #: SSH_MSG_USERAUTH_REQUEST [:rfc:`4252`]
    SSH_MSG_USERAUTH_REQUEST = 50

    #: SSH_MSG_USERAUTH_FAILURE [:rfc:`4252`]
    SSH_MSG_USERAUTH_FAILURE = 51

    #: SSH_MSG_USERAUTH_SUCCESS [:rfc:`4252`]
    SSH_MSG_USERAUTH_SUCCESS = 52

    #: SSH_MSG_USERAUTH_BANNER [:rfc:`4252`]
    SSH_MSG_USERAUTH_BANNER = 53

    #: SSH_MSG_USERAUTH_INFO_REQUEST [:rfc:`4256`]
    SSH_MSG_USERAUTH_INFO_REQUEST = 60

    #: SSH_MSG_USERAUTH_INFO_RESPONSE [:rfc:`4256`]
    SSH_MSG_USERAUTH_INFO_RESPONSE = 61

    #: SSH_MSG_GLOBAL_REQUEST [:rfc:`4254`]
    SSH_MSG_GLOBAL_REQUEST = 80

    #: SSH_MSG_REQUEST_SUCCESS [:rfc:`4254`]
    SSH_MSG_REQUEST_SUCCESS = 81

    #: SSH_MSG_REQUEST_FAILURE [:rfc:`4254`]
    SSH_MSG_REQUEST_FAILURE = 82

    #: SSH_MSG_CHANNEL_OPEN [:rfc:`4254`]
    SSH_MSG_CHANNEL_OPEN = 90

    #: SSH_MSG_CHANNEL_OPEN_CONFIRMATION [:rfc:`4254`]
    SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91

    #: SSH_MSG_CHANNEL_OPEN_FAILURE [:rfc:`4254`]
    SSH_MSG_CHANNEL_OPEN_FAILURE = 92

    #: SSH_MSG_CHANNEL_WINDOW_ADJUST [:rfc:`4254`]
    SSH_MSG_CHANNEL_WINDOW_ADJUST = 93

    #: SSH_MSG_CHANNEL_DATA [:rfc:`4254`]
    SSH_MSG_CHANNEL_DATA = 94

    #: SSH_MSG_CHANNEL_EXTENDED_DATA [:rfc:`4254`]
    SSH_MSG_CHANNEL_EXTENDED_DATA = 95

    #: SSH_MSG_CHANNEL_EOF [:rfc:`4254`]
    SSH_MSG_CHANNEL_EOF = 96

    #: SSH_MSG_CHANNEL_CLOSE [:rfc:`4254`]
    SSH_MSG_CHANNEL_CLOSE = 97

    #: SSH_MSG_CHANNEL_REQUEST [:rfc:`4254`]
    SSH_MSG_CHANNEL_REQUEST = 98

    #: SSH_MSG_CHANNEL_SUCCESS [:rfc:`4254`]
    SSH_MSG_CHANNEL_SUCCESS = 99

    #: SSH_MSG_CHANNEL_FAILURE [:rfc:`4254`]
    SSH_MSG_CHANNEL_FAILURE = 100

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
    def _missing_(cls, value: int) -> MessageNumber:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 9 <= value <= 19:
            #: Unassigned (Transport layer generic)
            return cls._unregistered_member(value, 'Unassigned')
        if 22 <= value <= 29:
            #: Unassigned (Algorithm negotiation)
            return cls._unregistered_member(value, 'Unassigned')
        if 30 <= value <= 49:
            #: Reserved (key exchange method specific) [:rfc:`4251`]
            return cls._unregistered_member(value, 'Reserved')
        if 54 <= value <= 59:
            #: Unassigned (User authentication generic)
            return cls._unregistered_member(value, 'Unassigned')
        if 62 <= value <= 79:
            #: Reserved (User authentication method specific) [:rfc:`4251`]
            return cls._unregistered_member(value, 'Reserved')
        if 83 <= value <= 89:
            #: Unassigned (Connection protocol generic)
            return cls._unregistered_member(value, 'Unassigned')
        if 101 <= value <= 127:
            #: Unassigned (Channel related messages)
            return cls._unregistered_member(value, 'Unassigned')
        if 128 <= value <= 191:
            #: Reserved (for client protocols)
            return cls._unregistered_member(value, 'Reserved')
        if 192 <= value <= 255:
            #: Reserved for Private Use (local extensions)
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
