# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""SNMPv2 Error Status Codes
===============================

.. module:: pcapkit.const.snmpv2.error_status

This module contains the constant enumeration for **SNMPv2 Error Status Codes**,
which is automatically generated from :class:`pcapkit.vendor.snmpv2.error_status.ErrorStatus`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ErrorStatus']


class ErrorStatus(EnumRegistry, IntEnum):
    """[ErrorStatus] SNMPv2 Error Status Codes [RFC 3416]"""

    #: noError [RFC 3416]
    noError = 0

    #: tooBig [RFC 3416]
    tooBig = 1

    #: noSuchName [RFC 3416]
    noSuchName = 2

    #: badValue [RFC 3416]
    badValue = 3

    #: readOnly [RFC 3416]
    readOnly = 4

    #: genErr [RFC 3416]
    genErr = 5

    #: noAccess [RFC 3416]
    noAccess = 6

    #: wrongType [RFC 3416]
    wrongType = 7

    #: wrongLength [RFC 3416]
    wrongLength = 8

    #: wrongEncoding [RFC 3416]
    wrongEncoding = 9

    #: wrongValue [RFC 3416]
    wrongValue = 10

    #: noCreation [RFC 3416]
    noCreation = 11

    #: inconsistentValue [RFC 3416]
    inconsistentValue = 12

    #: resourceUnavailable [RFC 3416]
    resourceUnavailable = 13

    #: commitFailed [RFC 3416]
    commitFailed = 14

    #: undoFailed [RFC 3416]
    undoFailed = 15

    #: authorizationError [RFC 3416]
    authorizationError = 16

    #: notWritable [RFC 3416]
    notWritable = 17

    #: inconsistentName [RFC 3416]
    inconsistentName = 18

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
        if not (isinstance(value, int) and 0 <= value <= 0x7FFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ErrorStatus:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0x7FFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
