# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""SNMPv1 Generic Trap Types
===============================

.. module:: pcapkit.const.snmpv1.generic_trap

This module contains the constant enumeration for **SNMPv1 Generic Trap Types**,
which is automatically generated from :class:`pcapkit.vendor.snmpv1.generic_trap.GenericTrap`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['GenericTrap']


class GenericTrap(EnumRegistry, IntEnum):
    """[GenericTrap] SNMPv1 Generic Trap Types [RFC 1157]"""

    #: coldStart [RFC 1157]
    coldStart = 0

    #: warmStart [RFC 1157]
    warmStart = 1

    #: linkDown [RFC 1157]
    linkDown = 2

    #: linkUp [RFC 1157]
    linkUp = 3

    #: authenticationFailure [RFC 1157]
    authenticationFailure = 4

    #: egpNeighborLoss [RFC 1157]
    egpNeighborLoss = 5

    #: enterpriseSpecific [RFC 1157]
    enterpriseSpecific = 6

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
    def _missing_(cls, value: int) -> GenericTrap:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0x7FFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
