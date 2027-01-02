# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Extended Special-Purpose MPLS Label Values
================================================

.. module:: pcapkit.const.mpls.extended_label

This module contains the constant enumeration for **Extended Special-Purpose MPLS Label Values**,
which is automatically generated from :class:`pcapkit.vendor.mpls.extended_label.ExtendedLabel`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExtendedLabel']


class ExtendedLabel(EnumRegistry, IntEnum):
    """[ExtendedLabel] Extended Special-Purpose MPLS Label Values"""

    #: Metadata Label Indicator (MLI) [:rfc:`8595`]
    Metadata_Label_Indicator = 16

    #: Metadata Present Indicator (MPI) [:rfc:`8595`]
    Metadata_Present_Indicator = 17

    #: Flow-ID Label Indicator (FLI) [:rfc:`9714`]
    Flow_ID_Label_Indicator = 18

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
        if not (isinstance(value, int) and 0 <= value <= 1048575):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ExtendedLabel:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 1048575):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0 <= value <= 15:
            #: Reserved. Never to be made available for allocation. [:rfc:`7274`]
            return cls._unregistered_member(value, 'Reserved')
        if 19 <= value <= 239:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 240 <= value <= 255:
            #: Reserved for Experimental Use [:rfc:`7274`]
            return cls._unregistered_member(value, 'Reserved_for_Experimental_Use')
        if 256 <= value <= 1048575:
            #: Reserved. Not to be made available for allocation without a new Standards
            #: Track RFC to define an allocation policy. [:rfc:`7274`]
            return cls._unregistered_member(value, 'Reserved')
        return super()._missing_(value)
