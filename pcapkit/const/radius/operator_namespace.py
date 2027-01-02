# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Operator Namespace Identifier for Attribute 126
=====================================================

.. module:: pcapkit.const.radius.operator_namespace

This module contains the constant enumeration for **Operator Namespace Identifier for Attribute 126**,
which is automatically generated from :class:`pcapkit.vendor.radius.operator_namespace.OperatorNamespace`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['OperatorNamespace']


class OperatorNamespace(EnumRegistry, IntEnum):
    """[OperatorNamespace] Operator Namespace Identifier for Attribute 126"""

    #: TADIG [:rfc:`5580`]
    TADIG = 48

    #: REALM [:rfc:`5580`]
    REALM = 49

    #: E212 [:rfc:`5580`]
    E212 = 50

    #: ICC [:rfc:`5580`]
    ICC = 51

    #: WBAID [WBA][Bruno Tomas]
    WBAID = 52

    #: Reserved [:rfc:`5580`]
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
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> OperatorNamespace:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x00 <= value <= 0x29:
            #: Reserved [:rfc:`5580`]
            return cls._unregistered_member(value, 'Reserved')
        if 0x35 <= value <= 0xFE:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return cls._unregistered_member(value, 'Unassigned')
