# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""CDP TLV Types
===================

.. module:: pcapkit.const.cdp.tlv_type

This module contains the constant enumeration for **CDP TLV Types**,
which is automatically generated from :class:`pcapkit.vendor.cdp.tlv_type.TLVType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['TLVType']


class TLVType(EnumRegistry, IntEnum):
    """[TLVType] CDP TLV Types"""

    #: Device ID
    Device_ID = 0x0001

    #: Address
    Address = 0x0002

    #: Port ID
    Port_ID = 0x0003

    #: Capabilities
    Capabilities = 0x0004

    #: Version
    Version = 0x0005

    #: Platform
    Platform = 0x0006

    #: IP Prefix
    IP_Prefix = 0x0007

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
    def _missing_(cls, value: int) -> TLVType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
