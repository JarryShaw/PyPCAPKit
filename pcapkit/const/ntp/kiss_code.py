# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""NTP Kiss-o'-Death Codes
=============================

.. module:: pcapkit.const.ntp.kiss_code

This module contains the constant enumeration for **NTP Kiss-o'-Death Codes**,
which is automatically generated from :class:`pcapkit.vendor.ntp.kiss_code.KissCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import StrEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['KissCode']


class KissCode(EnumRegistry, StrEnum):
    """[KissCode] NTP Kiss-o'-Death Codes"""

    #: The association belongs to a unicast server [:rfc:`5905`]
    ACST = 'ACST'

    #: Server authentication failed [:rfc:`5905`]
    AUTH = 'AUTH'

    #: Autokey sequence failed [:rfc:`5905`]
    AUTO = 'AUTO'

    #: The association belongs to a broadcast server [:rfc:`5905`]
    BCST = 'BCST'

    #: Cryptographic authentication or identification failed [:rfc:`5905`]
    CRYP = 'CRYP'

    #: Access denied by remote server [:rfc:`5905`]
    DENY = 'DENY'

    #: Lost peer in symmetric mode [:rfc:`5905`]
    DROP = 'DROP'

    #: Access denied due to local policy [:rfc:`5905`]
    RSTR = 'RSTR'

    #: The association has not yet synchronized for the first time [:rfc:`5905`]
    INIT = 'INIT'

    #: The association belongs to a dynamically discovered server [:rfc:`5905`]
    MCST = 'MCST'

    #: No key found. Either the key was never installed or is not trusted
    #: [:rfc:`5905`]
    NKEY = 'NKEY'

    #: Network Time Security (NTS) negative-acknowledgment (NAK)
    #: [:rfc:`8915#section-5.7`]
    NTSN = 'NTSN'

    #: Rate exceeded. The server has temporarily denied access because the client
    #: exceeded the rate threshold [:rfc:`5905`]
    RATE = 'RATE'

    #: Alteration of association from a remote host running ntpdc. [:rfc:`5905`]
    RMOT = 'RMOT'

    #: A step change in system time has occurred, but the association has not yet
    #: resynchronized [:rfc:`5905`]
    STEP = 'STEP'

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is an identifier, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not one to four printable ASCII
                characters, the four octets of the field without their padding
                (:rfc:`5905#section-7.3`, :rfc:`9748#section-4`).

        """
        if not (isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isprintable()):
            raise EnumValueError(f'{value!r} is not a valid {cls.__name__}')

    @classmethod
    def _missing_(cls, value: str) -> KissCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item. An identifier the registry does not
                list resolves to an unregistered member named after it
                (:issue:`860`).

        """
        if not (isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isprintable()):
            raise ValueError(f'{value!r} is not a valid {cls.__name__}')
        return cls._unregistered_member(value, value)
