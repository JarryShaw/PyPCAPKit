# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMP Extension Object Classes
===================================

.. module:: pcapkit.const.icmp.extension_class

This module contains the constant enumeration for **ICMP Extension Object Classes**,
which is automatically generated from :class:`pcapkit.vendor.icmp.extension_class.ExtensionClass`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExtensionClass']


class ExtensionClass(EnumRegistry, IntEnum):
    """[ExtensionClass] ICMP Extension Object Classes [:rfc:`4884`]"""

    #: MPLS Label Stack Class [:rfc:`4950`]
    MPLS_Label_Stack_Class = 1

    #: Interface Information Object [:rfc:`5837`]
    Interface_Information_Object = 2

    #: Interface Identification Object [:rfc:`8335`]
    Interface_Identification_Object = 3

    #: Extended Information [:rfc:`8883`]
    Extended_Information = 4

    #: Node Identification Object [draft-fenner-intarea-extended-icmp-hostid-01]
    Node_Identification_Object = 5

    #: Reflect All [RFC-ietf-6man-icmpv6-reflection-19]
    Reflect_All = 6

    #: Extended Interface Information Object [draft-mitchell-intarea-rfc5837bis-02,
    #: Section 5]
    Extended_Interface_Information_Object = 7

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
    def _missing_(cls, value: int) -> ExtensionClass:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 8 <= value <= 246:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 247 <= value <= 255:
            #: Reserved for Private Use [:rfc:`4884`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
