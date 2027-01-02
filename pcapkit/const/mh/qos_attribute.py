# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Quality-of-Service Attribute Registry
===========================================

.. module:: pcapkit.const.mh.qos_attribute

This module contains the constant enumeration for **Quality-of-Service Attribute Registry**,
which is automatically generated from :class:`pcapkit.vendor.mh.qos_attribute.QoSAttribute`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['QoSAttribute']


class QoSAttribute(EnumRegistry, IntEnum):
    """[QoSAttribute] Quality-of-Service Attribute Registry"""

    #: Reserved [:rfc:`7222`]
    Reserved_0 = 0

    #: Per-MN-Agg-Max-DL-Bit-Rate [:rfc:`7222`]
    Per_MN_Agg_Max_DL_Bit_Rate = 1

    #: Per-MN-Agg-Max-UL-Bit-Rate [:rfc:`7222`]
    Per_MN_Agg_Max_UL_Bit_Rate = 2

    #: Per-Session-Agg-Max-DL-Bit-Rate [:rfc:`7222`]
    Per_Session_Agg_Max_DL_Bit_Rate = 3

    #: Per-Session-Agg-Max-UL-Bit-Rate [:rfc:`7222`]
    Per_Session_Agg_Max_UL_Bit_Rate = 4

    #: Allocation-Retention-Priority [:rfc:`7222`]
    Allocation_Retention_Priority = 5

    #: Aggregate-Max-DL-Bit-Rate [:rfc:`7222`]
    Aggregate_Max_DL_Bit_Rate = 6

    #: Aggregate-Max-UL-Bit-Rate [:rfc:`7222`]
    Aggregate_Max_UL_Bit_Rate = 7

    #: Guaranteed-DL-Bit-Rate [:rfc:`7222`]
    Guaranteed_DL_Bit_Rate = 8

    #: Guaranteed-UL-Bit-Rate [:rfc:`7222`]
    Guaranteed_UL_Bit_Rate = 9

    #: QoS-Traffic-Selector [:rfc:`7222`]
    QoS_Traffic_Selector = 10

    #: QoS-Vendor-Specific-Attribute [:rfc:`7222`]
    QoS_Vendor_Specific_Attribute = 11

    #: Reserved [:rfc:`7222`]
    Reserved_255 = 255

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
    def _missing_(cls, value: int) -> QoSAttribute:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 12 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
