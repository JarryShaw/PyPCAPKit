# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP BAP Response Codes
============================

.. module:: pcapkit.const.ppp.bap_response_code

This module contains the constant enumeration for **PPP BAP Response Codes**,
which is automatically generated from :class:`pcapkit.vendor.ppp.bap_response_code.BAPResponseCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['BAPResponseCode']


class BAPResponseCode(EnumRegistry, IntEnum):
    """[BAPResponseCode] PPP BAP Response Codes [:rfc:`2125`]"""

    #: Request-Ack [:rfc:`2125#section-5.5`]
    Request_Ack = 0

    #: Request-Nak [:rfc:`2125#section-5.5`]
    Request_Nak = 1

    #: Request-Rej [:rfc:`2125#section-5.5`]
    Request_Rej = 2

    #: Request-Full-Nak [:rfc:`2125#section-5.5`]
    Request_Full_Nak = 3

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
    def _missing_(cls, value: int) -> BAPResponseCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: Unassigned [:rfc:`2125`]
        return cls._unregistered_member(value, 'Unassigned')
