# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ForCES OPER-TLV Types
===========================

.. module:: pcapkit.const.forces.oper_tlv_type

This module contains the constant enumeration for **ForCES OPER-TLV Types**,
which is automatically generated from :class:`pcapkit.vendor.forces.oper_tlv_type.OperTLVType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['OperTLVType']


class OperTLVType(EnumRegistry, IntEnum):
    """[OperTLVType] ForCES OPER-TLV Types"""

    #: Reserved [:rfc:`5810`]
    Reserved_0x0000 = 0x0000

    #: SET [:rfc:`5810`]
    SET = 0x0001

    #: SET-PROP [:rfc:`5810`]
    SET_PROP = 0x0002

    #: SET-RESPONSE [:rfc:`5810`]
    SET_RESPONSE = 0x0003

    #: SET-PROP-RESPONSE [:rfc:`5810`]
    SET_PROP_RESPONSE = 0x0004

    #: DEL [:rfc:`5810`]
    DEL = 0x0005

    #: DEL-RESPONSE [:rfc:`5810`]
    DEL_RESPONSE = 0x0006

    #: GET [:rfc:`5810`]
    GET = 0x0007

    #: GET-PROP [:rfc:`5810`]
    GET_PROP = 0x0008

    #: GET-RESPONSE [:rfc:`5810`]
    GET_RESPONSE = 0x0009

    #: GET-PROP-RESPONSE [:rfc:`5810`]
    GET_PROP_RESPONSE = 0x000A

    #: REPORT [:rfc:`5810`]
    REPORT = 0x000B

    #: COMMIT [:rfc:`5810`]
    COMMIT = 0x000C

    #: COMMIT-RESPONSE [:rfc:`5810`]
    COMMIT_RESPONSE = 0x000D

    #: TRCOMP [:rfc:`5810`]
    TRCOMP = 0x000E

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
    def _missing_(cls, value: int) -> OperTLVType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x000F <= value <= 0x7FFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x8000 <= value <= 0xFFFF:
            #: Reserved for Private Use [:rfc:`5810`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
