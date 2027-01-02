# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSerPool Parameter Types
==============================

.. module:: pcapkit.const.rserpool.parameter_type

This module contains the constant enumeration for **RSerPool Parameter Types**,
which is automatically generated from :class:`pcapkit.vendor.rserpool.parameter_type.ParameterType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ParameterType']


class ParameterType(EnumRegistry, IntEnum):
    """[ParameterType] RSerPool Parameter Types"""

    #: Reserved [:rfc:`5354`]
    Reserved_0x0000 = 0x0000

    #: IPv4 Address [:rfc:`5354`]
    IPv4_Address = 0x0001

    #: IPv6 Address [:rfc:`5354`]
    IPv6_Address = 0x0002

    #: DCCP Transport [:rfc:`5354`]
    DCCP_Transport = 0x0003

    #: SCTP Transport [:rfc:`5354`]
    SCTP_Transport = 0x0004

    #: TCP Transport [:rfc:`5354`]
    TCP_Transport = 0x0005

    #: UDP Transport [:rfc:`5354`]
    UDP_Transport = 0x0006

    #: UDP-Lite [:rfc:`5354`]
    UDP_Lite = 0x0007

    #: Pool Member Selection Policy [:rfc:`5354`]
    Pool_Member_Selection_Policy = 0x0008

    #: Pool Handle [:rfc:`5354`]
    Pool_Handle = 0x0009

    #: Pool Element [:rfc:`5354`]
    Pool_Element = 0x000A

    #: Server Information [:rfc:`5354`]
    Server_Information = 0x000B

    #: Operation Error [:rfc:`5354`]
    Operation_Error = 0x000C

    #: Cookie [:rfc:`5354`]
    Cookie = 0x000D

    #: PE Identifier [:rfc:`5354`]
    PE_Identifier = 0x000E

    #: PE Checksum [:rfc:`5354`]
    PE_Checksum = 0x000F

    #: Opaque Transport [:rfc:`5354`]
    Opaque_Transport = 0x0010

    #: IETF-defined extensions [:rfc:`5354`]
    IETF_defined_extensions = 0xFFFF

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
    def _missing_(cls, value: int) -> ParameterType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x0011 <= value <= 0xFFFE:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
