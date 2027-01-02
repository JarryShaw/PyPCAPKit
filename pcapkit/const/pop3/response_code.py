# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""POP3 Response Code
========================

.. module:: pcapkit.const.pop3.response_code

This module contains the constant enumeration for **POP3 Response Code**,
which is automatically generated from :class:`pcapkit.vendor.pop3.response_code.ResponseCode`.

"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from aenum import StrEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.corekit.sentinels import NO_DEFAULT
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ResponseCode']


class ResponseCode(EnumRegistry, StrEnum):
    """[ResponseCode] POP3 Response Code"""

    #: LOGIN-DELAY, in -ERR responses [:rfc:`2449`]
    LOGIN_DELAY = 'LOGIN-DELAY'

    #: IN-USE, in -ERR responses [:rfc:`2449`]
    IN_USE = 'IN-USE'

    #: SYS/PERM, in -ERR responses [:rfc:`3206`]
    SYS_PERM = 'SYS/PERM'

    #: SYS/TEMP, in -ERR responses [:rfc:`3206`]
    SYS_TEMP = 'SYS/TEMP'

    #: AUTH, in -ERR responses [:rfc:`3206`]
    AUTH = 'AUTH'

    #: UTF8, in -ERR responses [:rfc:`6856`]
    UTF8 = 'UTF8'

    @classmethod
    def get(cls, key: Any, default: Any = NO_DEFAULT) -> ResponseCode:
        """Resolve ``key`` to a member, folding a :class:`str` to upper case.

        A response code is read case-insensitively (:rfc:`2449#section-8`),
        and each member is valued its code in upper case.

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
        """Reject ``value`` unless it is a code, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not a :class:`str` of one or more
                levels separated by ``/``, as the ``resp-code`` grammar of
                :rfc:`2449#section-3` has them inside its brackets.

        """
        if not (isinstance(value, str) and re.fullmatch(r'[\x21-\x2e\x30-\x5c\x5e-\x7f]+(?:/[\x21-\x2e\x30-\x5c\x5e-\x7f]+)*', value)):
            raise EnumValueError(f'{value!r} is not a valid {cls.__name__}')

    @classmethod
    def _missing_(cls, value: str) -> ResponseCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item, matched case-insensitively and by its
                longest prefix of whole levels that a member carries, since a
                client ignores the levels it does not know
                (:rfc:`2449#section-8`). A code no such prefix matches resolves
                to an unregistered member named after it in upper case and
                valued as given (:issue:`860`).

        """
        if not (isinstance(value, str) and re.fullmatch(r'[\x21-\x2e\x30-\x5c\x5e-\x7f]+(?:/[\x21-\x2e\x30-\x5c\x5e-\x7f]+)*', value)):
            raise ValueError(f'{value!r} is not a valid {cls.__name__}')
        levels = value.upper().split('/')
        for end in range(len(levels), 0, -1):
            prefix = '/'.join(levels[:end])
            if prefix in cls._value2member_map_:
                return cls._value2member_map_[prefix]
        return cls._unregistered_member(value, value.upper())
