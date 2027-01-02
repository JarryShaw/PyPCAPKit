# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP LCP and IPCP Codes
============================

.. module:: pcapkit.const.ppp.code

This module contains the constant enumeration for **PPP LCP and IPCP Codes**,
which is automatically generated from :class:`pcapkit.vendor.ppp.code.Code`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Code']


class Code(EnumRegistry, IntEnum):
    """[Code] PPP LCP and IPCP Codes"""

    #: Vendor Specific [:rfc:`2153`]
    Vendor_Specific = 0

    #: Configure-Request [:rfc:`1661`]
    Configure_Request = 1

    #: Configure-Ack [:rfc:`1661`]
    Configure_Ack = 2

    #: Configure-Nak [:rfc:`1661`]
    Configure_Nak = 3

    #: Configure-Reject [:rfc:`1661`]
    Configure_Reject = 4

    #: Terminate-Request [:rfc:`1661`]
    Terminate_Request = 5

    #: Terminate-Ack [:rfc:`1661`]
    Terminate_Ack = 6

    #: Code-Reject [:rfc:`1661`]
    Code_Reject = 7

    #: Protocol-Reject [:rfc:`1661`]
    Protocol_Reject = 8

    #: Echo-Request [:rfc:`1661`]
    Echo_Request = 9

    #: Echo-Reply [:rfc:`1661`]
    Echo_Reply = 10

    #: Discard-Request [:rfc:`1661`]
    Discard_Request = 11

    #: Identification [:rfc:`1570`]
    Identification = 12

    #: Time-Remaining [:rfc:`1570`]
    Time_Remaining = 13

    #: Reset-Request [:rfc:`1962`]
    Reset_Request = 14

    #: Reset-Reply [:rfc:`1962`]
    Reset_Reply = 15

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
    def _missing_(cls, value: int) -> Code:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 16 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
