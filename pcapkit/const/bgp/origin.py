# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP ORIGIN Attribute Values
=================================

.. module:: pcapkit.const.bgp.origin

This module contains the constant enumeration for **BGP ORIGIN Attribute Values**,
which is automatically generated from :class:`pcapkit.vendor.bgp.origin.Origin`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Origin']


class Origin(EnumRegistry, IntEnum):
    """[Origin] BGP ORIGIN Attribute Values [RFC 4271]"""

    #: IGP, Network Layer Reachability Information is interior to the originating
    #: AS [:rfc:`4271`]
    IGP = 0

    #: EGP, Network Layer Reachability Information learned via the EGP protocol
    #: [:rfc:`904`] [:rfc:`4271`]
    EGP = 1

    #: INCOMPLETE, Network Layer Reachability Information learned by some other
    #: means [:rfc:`4271`]
    INCOMPLETE = 2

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
    def _missing_(cls, value: int) -> Origin:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: undefined, which makes the attribute malformed [:rfc:`7606`]
        return cls._unregistered_member(value, 'Unassigned')
