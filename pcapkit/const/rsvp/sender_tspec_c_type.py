# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Class Types or C-Types - 12 SENDER_TSPEC
===================================================

.. module:: pcapkit.const.rsvp.sender_tspec_c_type

This module contains the constant enumeration for **RSVP Class Types or C-Types - 12 SENDER_TSPEC**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.sender_tspec_c_type.SenderTspecCType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['SenderTspecCType']


class SenderTspecCType(EnumRegistry, IntEnum):
    """[SenderTspecCType] RSVP Class Types or C-Types - 12 SENDER_TSPEC"""

    #: Int-serv [:rfc:`2210`]
    Int_serv = 2

    #: Deprecated [IESG, "IESG on IANA allocations for
    #: ietf-ccamp-gmpls-sonet-sdh-08.txt" January 2004.]
    Deprecated = 3

    #: SONET/SDH SENDER_TSPEC [:rfc:`4606`]
    SONET_SDH_SENDER_TSPEC = 4

    #: G.709 [:rfc:`4328`]
    G_709 = 5

    #: Ethernet SENDER_TSPEC [:rfc:`6003`]
    Ethernet_SENDER_TSPEC = 6

    #: OTN-TDM [:rfc:`7139`]
    OTN_TDM = 7

    #: SSON SENDER_TSPEC [:rfc:`7792`]
    SSON_SENDER_TSPEC = 8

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
    def _missing_(cls, value: int) -> SenderTspecCType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
