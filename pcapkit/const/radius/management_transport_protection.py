# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 134, Management-Transport-Protection Attribute
================================================================================

.. module:: pcapkit.const.radius.management_transport_protection

This module contains the constant enumeration for **Values for RADIUS Attribute 134, Management-Transport-Protection Attribute**,
which is automatically generated from :class:`pcapkit.vendor.radius.management_transport_protection.ManagementTransportProtection`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ManagementTransportProtection']


class ManagementTransportProtection(EnumRegistry, IntEnum):
    """[ManagementTransportProtection] Values for RADIUS Attribute 134, Management-Transport-Protection Attribute"""

    #: No-Protection [:rfc:`5607`]
    No_Protection = 1

    #: Integrity-Protection [:rfc:`5607`]
    Integrity_Protection = 2

    #: Integrity-Confidentiality-Protection [:rfc:`5607`]
    Integrity_Confidentiality_Protection = 3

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ManagementTransportProtection:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
