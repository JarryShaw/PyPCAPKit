# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""SNMPv2 PDU Types
======================

.. module:: pcapkit.const.snmpv2.pdu_type

This module contains the constant enumeration for **SNMPv2 PDU Types**,
which is automatically generated from :class:`pcapkit.vendor.snmpv2.pdu_type.PDUType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PDUType']


class PDUType(EnumRegistry, IntEnum):
    """[PDUType] SNMPv2 PDU Types [RFC 3416]"""

    #: GetRequest-PDU [RFC 3416]
    GetRequest_PDU = 0

    #: GetNextRequest-PDU [RFC 3416]
    GetNextRequest_PDU = 1

    #: Response-PDU [RFC 3416]
    Response_PDU = 2

    #: SetRequest-PDU [RFC 3416]
    SetRequest_PDU = 3

    #: GetBulkRequest-PDU [RFC 3416]
    GetBulkRequest_PDU = 5

    #: InformRequest-PDU [RFC 3416]
    InformRequest_PDU = 6

    #: SNMPv2-Trap-PDU [RFC 3416]
    SNMPv2_Trap_PDU = 7

    #: Report-PDU [RFC 3416]
    Report_PDU = 8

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
        if not (isinstance(value, int) and 0 <= value <= 30):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> PDUType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 30):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
