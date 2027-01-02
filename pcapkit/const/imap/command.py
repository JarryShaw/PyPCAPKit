# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""IMAP Command
==================

.. module:: pcapkit.const.imap.command

This module contains the constant enumeration for **IMAP Command**,
which is automatically generated from :class:`pcapkit.vendor.imap.command.Command`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import StrEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.corekit.sentinels import NO_DEFAULT
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Command']


class Command(EnumRegistry, StrEnum):
    """[Command] IMAP Command"""

    #: CAPABILITY [:rfc:`3501#section-6.1.1`][:rfc:`9051#section-6.1.1`]
    CAPABILITY = 'CAPABILITY'

    #: NOOP [:rfc:`3501#section-6.1.2`][:rfc:`9051#section-6.1.2`]
    NOOP = 'NOOP'

    #: LOGOUT [:rfc:`3501#section-6.1.3`][:rfc:`9051#section-6.1.3`]
    LOGOUT = 'LOGOUT'

    #: STARTTLS [:rfc:`3501#section-6.2.1`][:rfc:`9051#section-6.2.1`]
    STARTTLS = 'STARTTLS'

    #: AUTHENTICATE auth-type [initial-resp]
    #: [:rfc:`3501#section-6.2.2`][:rfc:`9051#section-6.2.2`]
    AUTHENTICATE = 'AUTHENTICATE'

    #: LOGIN userid password [:rfc:`3501#section-6.2.3`][:rfc:`9051#section-6.2.3`]
    LOGIN = 'LOGIN'

    #: ENABLE capability [capability ...] [:rfc:`9051#section-6.3.1`]
    ENABLE = 'ENABLE'

    #: SELECT mailbox [:rfc:`3501#section-6.3.1`][:rfc:`9051#section-6.3.2`]
    SELECT = 'SELECT'

    #: EXAMINE mailbox [:rfc:`3501#section-6.3.2`][:rfc:`9051#section-6.3.3`]
    EXAMINE = 'EXAMINE'

    #: CREATE mailbox [:rfc:`3501#section-6.3.3`][:rfc:`9051#section-6.3.4`]
    CREATE = 'CREATE'

    #: DELETE mailbox [:rfc:`3501#section-6.3.4`][:rfc:`9051#section-6.3.5`]
    DELETE = 'DELETE'

    #: RENAME mailbox mailbox
    #: [:rfc:`3501#section-6.3.5`][:rfc:`9051#section-6.3.6`]
    RENAME = 'RENAME'

    #: SUBSCRIBE mailbox [:rfc:`3501#section-6.3.6`][:rfc:`9051#section-6.3.7`]
    SUBSCRIBE = 'SUBSCRIBE'

    #: UNSUBSCRIBE mailbox [:rfc:`3501#section-6.3.7`][:rfc:`9051#section-6.3.8`]
    UNSUBSCRIBE = 'UNSUBSCRIBE'

    #: LIST [list-select-opts] mailbox mbox-or-pat [list-return-opts]
    #: [:rfc:`3501#section-6.3.8`][:rfc:`9051#section-6.3.9`]
    LIST = 'LIST'

    #: LSUB mailbox list-mailbox [:rfc:`3501#section-6.3.9`]
    LSUB = 'LSUB'

    #: NAMESPACE [:rfc:`9051#section-6.3.10`]
    NAMESPACE = 'NAMESPACE'

    #: STATUS mailbox (status-att [status-att ...])
    #: [:rfc:`3501#section-6.3.10`][:rfc:`9051#section-6.3.11`]
    STATUS = 'STATUS'

    #: APPEND mailbox [flag-list] [date-time] literal
    #: [:rfc:`3501#section-6.3.11`][:rfc:`9051#section-6.3.12`]
    APPEND = 'APPEND'

    #: IDLE [:rfc:`9051#section-6.3.13`]
    IDLE = 'IDLE'

    #: CHECK [:rfc:`3501#section-6.4.1`]
    CHECK = 'CHECK'

    #: CLOSE [:rfc:`3501#section-6.4.2`][:rfc:`9051#section-6.4.1`]
    CLOSE = 'CLOSE'

    #: UNSELECT [:rfc:`9051#section-6.4.2`]
    UNSELECT = 'UNSELECT'

    #: EXPUNGE [:rfc:`3501#section-6.4.3`][:rfc:`9051#section-6.4.3`]
    EXPUNGE = 'EXPUNGE'

    #: SEARCH [search-return-opts] search-program
    #: [:rfc:`3501#section-6.4.4`][:rfc:`9051#section-6.4.4`]
    SEARCH = 'SEARCH'

    #: FETCH sequence-set (ALL / FULL / FAST / fetch-att / (fetch-att [fetch-att
    #: ...])) [:rfc:`3501#section-6.4.5`][:rfc:`9051#section-6.4.5`]
    FETCH = 'FETCH'

    #: STORE sequence-set store-att-flags
    #: [:rfc:`3501#section-6.4.6`][:rfc:`9051#section-6.4.6`]
    STORE = 'STORE'

    #: COPY sequence-set mailbox
    #: [:rfc:`3501#section-6.4.7`][:rfc:`9051#section-6.4.7`]
    COPY = 'COPY'

    #: MOVE sequence-set mailbox [:rfc:`9051#section-6.4.8`]
    MOVE = 'MOVE'

    #: UID (copy / move / fetch / search / store / uid-expunge)
    #: [:rfc:`3501#section-6.4.8`][:rfc:`9051#section-6.4.9`]
    UID = 'UID'

    @classmethod
    def get(cls, key: Any, default: Any = NO_DEFAULT) -> Command:
        """Resolve ``key`` to a member, folding a :class:`str` to upper case.

        Command names are not case-sensitive (:rfc:`9051#section-9`), and each
        member is named, and valued, its command in upper case.

        Args:
            key: Key to get enum item.
            default: An already-registered value to fall back to, as
                :meth:`~pcapkit.corekit.enum.EnumLookup.get` takes it.

        Returns:
            The member ``key`` names or carries.

        Raises:
            EnumKeyError: If ``key`` names no member and there is no usable
                ``default``.
            EnumValueError: If ``key`` is not a :class:`str` and there is no
                usable ``default``.

        """
        if isinstance(key, str):
            return super().get(key.upper(), default)
        return super().get(key, default)

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is a :class:`str`, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not a :class:`str`.

        """
        if not isinstance(value, str):
            raise EnumValueError(f'{value!r} is not a valid {cls.__name__}')

    @classmethod
    def _missing_(cls, value: str) -> Command:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item, matched case-insensitively against the
                member names (:rfc:`9051#section-9`). A command no member names
                resolves to an unregistered member named after it in upper case
                and valued as given (:issue:`860`).

        """
        if not isinstance(value, str):
            raise ValueError(f'{value!r} is not a valid {cls.__name__}')
        name = value.upper()
        if name in cls._member_map_:  # pylint: disable=no-member
            return cls._member_map_[name]  # pylint: disable=no-member
        return cls._unregistered_member(value, name)
