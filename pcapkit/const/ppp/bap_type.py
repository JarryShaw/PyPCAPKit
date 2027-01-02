# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP BAP Datagram Types
============================

.. module:: pcapkit.const.ppp.bap_type

This module contains the constant enumeration for **PPP BAP Datagram Types**,
which is automatically generated from :class:`pcapkit.vendor.ppp.bap_type.BAPType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['BAPType']


class BAPType(EnumRegistry, IntEnum):
    """[BAPType] PPP BAP Datagram Types [:rfc:`2125`]"""

    #: Call-Request [:rfc:`2125#section-5.5.1`]
    Call_Request = 1

    #: Call-Response [:rfc:`2125#section-5.5.2`]
    Call_Response = 2

    #: Callback-Request [:rfc:`2125#section-5.5.3`]
    Callback_Request = 3

    #: Callback-Response [:rfc:`2125#section-5.5.4`]
    Callback_Response = 4

    #: Link-Drop-Query-Request [:rfc:`2125#section-5.5.5`]
    Link_Drop_Query_Request = 5

    #: Link-Drop-Query-Response [:rfc:`2125#section-5.5.6`]
    Link_Drop_Query_Response = 6

    #: Call-Status-Indication [:rfc:`2125#section-5.5.7`]
    Call_Status_Indication = 7

    #: Call-Status-Response [:rfc:`2125#section-5.5.8`]
    Call_Status_Response = 8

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
    def _missing_(cls, value: int) -> BAPType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: Unassigned [:rfc:`2125`]
        return cls._unregistered_member(value, 'Unassigned')
