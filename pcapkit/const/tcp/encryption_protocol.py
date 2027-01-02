# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""TCP Encryption Protocol Identifiers
=========================================

.. module:: pcapkit.const.tcp.encryption_protocol

This module contains the constant enumeration for **TCP Encryption Protocol Identifiers**,
which is automatically generated from :class:`pcapkit.vendor.tcp.encryption_protocol.EncryptionProtocol`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['EncryptionProtocol']


class EncryptionProtocol(EnumRegistry, IntEnum):
    """[EncryptionProtocol] TCP Encryption Protocol Identifiers [:rfc:`8547`]"""

    #: Experimental Use [:rfc:`8547`]
    Experimental_Use = 0x20

    #: TCPCRYPT_ECDHE_P256 [:rfc:`8548`]
    TCPCRYPT_ECDHE_P256 = 0x21

    #: TCPCRYPT_ECDHE_P521 [:rfc:`8548`]
    TCPCRYPT_ECDHE_P521 = 0x22

    #: TCPCRYPT_ECDHE_Curve25519 [:rfc:`8548`]
    TCPCRYPT_ECDHE_Curve25519 = 0x23

    #: TCPCRYPT_ECDHE_Curve448 [:rfc:`8548`]
    TCPCRYPT_ECDHE_Curve448 = 0x24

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
        if not (isinstance(value, int) and 0x20 <= value <= 0x7F):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> EncryptionProtocol:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x20 <= value <= 0x7F):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x25 <= value <= 0x6f:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x70 <= value <= 0x7f:
            #: Reserved for extended values [:rfc:`8547`]
            return cls._unregistered_member(value, 'Reserved_for_extended_values')
        return super()._missing_(value)
