# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ForCES TLV Types
======================

.. module:: pcapkit.const.forces.tlv_type

This module contains the constant enumeration for **ForCES TLV Types**,
which is automatically generated from :class:`pcapkit.vendor.forces.tlv_type.TLVType`.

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
    """[TLVType] ForCES TLV Types"""

    #: Reserved [:rfc:`5810`]
    Reserved_0x0000 = 0x0000

    #: REDIRECT-TLV [:rfc:`5810`]
    REDIRECT_TLV = 0x0001

    #: ASResult-TLV [:rfc:`5810`]
    ASResult_TLV = 0x0010

    #: ASTreason-TLV [:rfc:`5810`]
    ASTreason_TLV = 0x0011

    #: PATH-DATA-TLV [:rfc:`5810`]
    PATH_DATA_TLV = 0x0110

    #: KEYINFO-TLV [:rfc:`5810`]
    KEYINFO_TLV = 0x0111

    #: FULLDATA-TLV [:rfc:`5810`]
    FULLDATA_TLV = 0x0112

    #: SPARSEDATA-TLV [:rfc:`5810`]
    SPARSEDATA_TLV = 0x0113

    #: RESULT-TLV [:rfc:`5810`]
    RESULT_TLV = 0x0114

    #: METADATA-TLV [:rfc:`5810`]
    METADATA_TLV = 0x0115

    #: REDIRECTDATA-TLV [:rfc:`5810`]
    REDIRECTDATA_TLV = 0x0116

    #: TABLERANGE-TLV [:rfc:`7391`]
    TABLERANGE_TLV = 0x0117

    #: EXTENDEDRESULT-TLV [:rfc:`7391`]
    EXTENDEDRESULT_TLV = 0x0118

    #: LFBselect-TLV [:rfc:`5810`]
    LFBselect_TLV = 0x1000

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
        if 0x0002 <= value <= 0x000F:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x0012 <= value <= 0x010F:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x0119 <= value <= 0x0FFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x1001 <= value <= 0x7FFF:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 0x8000 <= value <= 0xFFFF:
            #: Reserved for Private Use [:rfc:`5810`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
