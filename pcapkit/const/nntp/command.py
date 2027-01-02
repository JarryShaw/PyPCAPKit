# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""NNTP Command
==================

.. module:: pcapkit.const.nntp.command

This module contains the constant enumeration for **NNTP Command**,
which is automatically generated from :class:`pcapkit.vendor.nntp.command.Command`.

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
    """[Command] NNTP Command"""

    #: ARTICLE [message-id / number] [:rfc:`3977#section-6.2.1`]
    ARTICLE = 'ARTICLE'

    #: BODY [message-id / number] [:rfc:`3977#section-6.2.3`]
    BODY = 'BODY'

    #: CAPABILITIES [keyword] [:rfc:`3977#section-5.2`]
    CAPABILITIES = 'CAPABILITIES'

    #: DATE [:rfc:`3977#section-7.1`]
    DATE = 'DATE'

    #: GROUP group [:rfc:`3977#section-6.1.1`]
    GROUP = 'GROUP'

    #: HDR field [message-id / range] [:rfc:`3977#section-8.5`]
    HDR = 'HDR'

    #: HEAD [message-id / number] [:rfc:`3977#section-6.2.2`]
    HEAD = 'HEAD'

    #: HELP [:rfc:`3977#section-7.2`]
    HELP = 'HELP'

    #: IHAVE message-id [:rfc:`3977#section-6.3.2`]
    IHAVE = 'IHAVE'

    #: LAST [:rfc:`3977#section-6.1.3`]
    LAST = 'LAST'

    #: LIST [keyword [wildmat / argument]]
    #: [:rfc:`3977#section-7.6.1`][:rfc:`6048#section-2`]
    LIST = 'LIST'

    #: LISTGROUP [group [range]] [:rfc:`3977#section-6.1.2`]
    LISTGROUP = 'LISTGROUP'

    #: MODE READER / STREAM [:rfc:`3977#section-5.3`][:rfc:`4644#section-2.3`]
    MODE = 'MODE'

    #: NEWGROUPS date time [GMT] [:rfc:`3977#section-7.3`]
    NEWGROUPS = 'NEWGROUPS'

    #: NEWNEWS wildmat date time [GMT] [:rfc:`3977#section-7.4`]
    NEWNEWS = 'NEWNEWS'

    #: NEXT [:rfc:`3977#section-6.1.4`]
    NEXT = 'NEXT'

    #: OVER [message-id / range] [:rfc:`3977#section-8.3`]
    OVER = 'OVER'

    #: POST [:rfc:`3977#section-6.3.1`]
    POST = 'POST'

    #: QUIT [:rfc:`3977#section-5.4`]
    QUIT = 'QUIT'

    #: STAT [message-id / number] [:rfc:`3977#section-6.2.4`]
    STAT = 'STAT'

    #: AUTHINFO USER username / PASS password / SASL mechanism [initial-response]
    #: [:rfc:`4643#section-2.3`][:rfc:`4643#section-2.4`]
    AUTHINFO = 'AUTHINFO'

    #: STARTTLS [:rfc:`4642#section-2.2`][:rfc:`8143#section-2`]
    STARTTLS = 'STARTTLS'

    #: CHECK message-id [:rfc:`4644#section-2.4`]
    CHECK = 'CHECK'

    #: TAKETHIS message-id [:rfc:`4644#section-2.5`]
    TAKETHIS = 'TAKETHIS'

    #: COMPRESS algorithm [:rfc:`8054#section-2.2`]
    COMPRESS = 'COMPRESS'

    @classmethod
    def get(cls, key: Any, default: Any = NO_DEFAULT) -> Command:
        """Resolve ``key`` to a member, folding a :class:`str` to upper case.

        Command keywords are not case-sensitive (:rfc:`3977#section-3.1`), and
        each member is named, and valued, its keyword in upper case.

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
                member names (:rfc:`3977#section-3.1`). A keyword no member names
                resolves to an unregistered member named after it in upper case
                and valued as given (:issue:`860`).

        """
        if not isinstance(value, str):
            raise ValueError(f'{value!r} is not a valid {cls.__name__}')
        name = value.upper()
        if name in cls._member_map_:  # pylint: disable=no-member
            return cls._member_map_[name]  # pylint: disable=no-member
        return cls._unregistered_member(value, name)
