# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""UDP Option Kind Numbers
=============================

.. module:: pcapkit.const.udp.option

This module contains the constant enumeration for **UDP Option Kind Numbers**,
which is automatically generated from :class:`pcapkit.vendor.udp.option.Option`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Option']


class Option(EnumRegistry, IntEnum):
    """[Option] UDP Option Kind Numbers"""

    #: End of Options List (EOL) [:rfc:`9868`]
    End_of_Options_List = 0

    #: No Operation (NOP) [:rfc:`9868`]
    No_Operation = 1

    #: Additional Payload Checksum (APC) [:rfc:`9868`]
    Additional_Payload_Checksum = 2

    #: Fragmentation (FRAG) [:rfc:`9868`]
    Fragmentation = 3

    #: Maximum Datagram Size (MDS) [:rfc:`9868`]
    Maximum_Datagram_Size = 4

    #: Maximum Reassembled Datagram Size (MRDS) [:rfc:`9868`]
    Maximum_Reassembled_Datagram_Size = 5

    #: Request (REQ) [:rfc:`9868`]
    Request = 6

    #: Response (RES) [:rfc:`9868`]
    Response = 7

    #: Timestamp (TIME) [:rfc:`9868`]
    Timestamp = 8

    #: RESERVED for Authentication (AUTH)
    #: [:rfc:`9868`][draft-touch-tsvwg-udp-auth-opt-00]
    RESERVED_for_Authentication = 9

    #: [RFC 3692]-style experiments (EXP) [:rfc:`9868`]
    RFC_3692_style_experiments = 127

    #: Reserved for UNSAFE Compression (UCMP) [:rfc:`9868`]
    Reserved_for_UNSAFE_Compression = 192

    #: Reserved for UNSAFE Encryption (UENC) [:rfc:`9868`]
    Reserved_for_UNSAFE_Encryption = 193

    #: [RFC 3692]-style UNSAFE experiments (UEXP) [:rfc:`9868`]
    RFC_3692_style_UNSAFE_experiments = 254

    #: Reserved - UNSAFE [:rfc:`9868`]
    Reserved_UNSAFE = 255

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
    def _missing_(cls, value: int) -> Option:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 10 <= value <= 126:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 128 <= value <= 191:
            #: Reserved [:rfc:`9868`]
            return cls._unregistered_member(value, 'Reserved')
        if 194 <= value <= 253:
            #: Unassigned - UNSAFE
            return cls._unregistered_member(value, 'Unassigned - UNSAFE')
        return super()._missing_(value)
