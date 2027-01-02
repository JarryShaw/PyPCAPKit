# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCPv6 Status Codes
=========================

.. module:: pcapkit.const.dhcpv6.status_code

This module contains the constant enumeration for **DHCPv6 Status Codes**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.status_code.StatusCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['StatusCode']


class StatusCode(EnumRegistry, IntEnum):
    """[StatusCode] DHCPv6 Status Codes"""

    #: Success [:rfc:`9915`]
    Success = 0

    #: UnspecFail [:rfc:`9915`]
    UnspecFail = 1

    #: NoAddrsAvail [:rfc:`9915`]
    NoAddrsAvail = 2

    #: NoBinding [:rfc:`9915`]
    NoBinding = 3

    #: NotOnLink [:rfc:`9915`]
    NotOnLink = 4

    #: UseMulticast (Obsolete) [:rfc:`9915`]
    UseMulticast = 5

    #: NoPrefixAvail [:rfc:`3633`][:rfc:`9915`]
    NoPrefixAvail = 6

    #: UnknownQueryType [:rfc:`5007`]
    UnknownQueryType = 7

    #: MalformedQuery [:rfc:`5007`]
    MalformedQuery = 8

    #: NotConfigured [:rfc:`5007`]
    NotConfigured = 9

    #: NotAllowed [:rfc:`5007`]
    NotAllowed = 10

    #: QueryTerminated [:rfc:`5460`]
    QueryTerminated = 11

    #: DataMissing [:rfc:`7653`]
    DataMissing = 12

    #: CatchUpComplete [:rfc:`7653`]
    CatchUpComplete = 13

    #: NotSupported [:rfc:`7653`]
    NotSupported = 14

    #: TLSConnectionRefused [:rfc:`7653`]
    TLSConnectionRefused = 15

    #: AddressInUse [:rfc:`8156`]
    AddressInUse = 16

    #: ConfigurationConflict [:rfc:`8156`]
    ConfigurationConflict = 17

    #: MissingBindingInformation [:rfc:`8156`]
    MissingBindingInformation = 18

    #: OutdatedBindingInformation [:rfc:`8156`]
    OutdatedBindingInformation = 19

    #: ServerShuttingDown [:rfc:`8156`]
    ServerShuttingDown = 20

    #: DNSUpdateNotSupported [:rfc:`8156`]
    DNSUpdateNotSupported = 21

    #: ExcessiveTimeSkew [:rfc:`8156`]
    ExcessiveTimeSkew = 22

    #: NoSRv6LocatorAvail [:rfc:`10038`]
    NoSRv6LocatorAvail = 23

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
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> StatusCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 24 <= value <= 65535:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
