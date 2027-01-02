# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RADIUS Data Types
=======================

.. module:: pcapkit.const.radius.data_type

This module contains the constant enumeration for **RADIUS Data Types**,
which is automatically generated from :class:`pcapkit.vendor.radius.data_type.DataType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['DataType']


class DataType(EnumRegistry, IntEnum):
    """[DataType] RADIUS Data Types"""

    #: integer [:rfc:`2865`][:rfc:`8044`]
    integer = 1

    #: enum [:rfc:`2865`][:rfc:`8044`]
    enum = 2

    #: time [:rfc:`2865`][:rfc:`8044`]
    time = 3

    #: text [:rfc:`2865`][:rfc:`8044`]
    text = 4

    #: string [:rfc:`2865`][:rfc:`8044`]
    string = 5

    #: concat [:rfc:`8044`]
    concat = 6

    #: ifid [:rfc:`3162`][:rfc:`8044`]
    ifid = 7

    #: ipv4addr [:rfc:`2865`][:rfc:`8044`]
    ipv4addr = 8

    #: ipv6addr [:rfc:`3162`][:rfc:`8044`]
    ipv6addr = 9

    #: ipv6prefix [:rfc:`3162`][:rfc:`8044`]
    ipv6prefix = 10

    #: ipv4prefix [:rfc:`6572`][:rfc:`8044`]
    ipv4prefix = 11

    #: integer64 [:rfc:`6929`][:rfc:`8044`]
    integer64 = 12

    #: tlv [:rfc:`6929`][:rfc:`8044`]
    tlv = 13

    #: vsa [:rfc:`2865`][:rfc:`8044`]
    vsa = 14

    #: extended [:rfc:`6929`][:rfc:`8044`]
    extended = 15

    #: long-extended [:rfc:`6929`][:rfc:`8044`]
    long_extended = 16

    #: evs [:rfc:`6929`][:rfc:`8044`]
    evs = 17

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
        if not (isinstance(value, int) and value >= 0):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> DataType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and value >= 0):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
