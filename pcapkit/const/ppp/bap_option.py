# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP BAP Datagram Option Types
===================================

.. module:: pcapkit.const.ppp.bap_option

This module contains the constant enumeration for **PPP BAP Datagram Option Types**,
which is automatically generated from :class:`pcapkit.vendor.ppp.bap_option.BAPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['BAPOption']


class BAPOption(EnumRegistry, IntEnum):
    """[BAPOption] PPP BAP Datagram Option Types [:rfc:`2125`]"""

    #: Link-Type [:rfc:`2125#section-6.1`]
    Link_Type = 1

    #: Phone-Delta [:rfc:`2125#section-6.2`]
    Phone_Delta = 2

    #: No-Phone-Number-Needed [:rfc:`2125#section-6.3`]
    No_Phone_Number_Needed = 3

    #: Reason [:rfc:`2125#section-6.4`]
    Reason = 4

    #: Link-Discriminator [:rfc:`2125#section-6.5`]
    Link_Discriminator = 5

    #: Call-Status [:rfc:`2125#section-6.6`]
    Call_Status = 6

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
    def _missing_(cls, value: int) -> BAPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: Unassigned [:rfc:`2125`]
        return cls._unregistered_member(value, 'Unassigned')
