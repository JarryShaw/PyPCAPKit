# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MPLS Label Stack Class Sub-types
======================================

.. module:: pcapkit.const.icmp.mpls_label_stack_subtype

This module contains the constant enumeration for **MPLS Label Stack Class Sub-types**,
which is automatically generated from :class:`pcapkit.vendor.icmp.mpls_label_stack_subtype.MPLSLabelStackSubtype`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MPLSLabelStackSubtype']


class MPLSLabelStackSubtype(EnumRegistry, IntEnum):
    """[MPLSLabelStackSubtype] MPLS Label Stack Class Sub-types [:rfc:`4950`]"""

    #: Reserved [:rfc:`4950`]
    Reserved_0 = 0

    #: Incoming MPLS Label Stack [:rfc:`4950`]
    Incoming_MPLS_Label_Stack = 1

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
    def _missing_(cls, value: int) -> MPLSLabelStackSubtype:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 2 <= value <= 246:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 247 <= value <= 255:
            #: Reserved for private use [:rfc:`4950`]
            return cls._unregistered_member(value, 'Reserved_for_private_use')
        return super()._missing_(value)
