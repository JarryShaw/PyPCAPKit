# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP CBCP Callback Configuration Option Types
==================================================

.. module:: pcapkit.const.ppp.cbcp_option

This module contains the constant enumeration for **PPP CBCP Callback Configuration Option Types**,
which is automatically generated from :class:`pcapkit.vendor.ppp.cbcp_option.CBCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['CBCPOption']


class CBCPOption(EnumRegistry, IntEnum):
    """[CBCPOption] PPP CBCP Callback Configuration Option Types [MS-CBCP]"""

    #: No callback [MS-CBCP section 2.2.3]
    No_Callback = 1

    #: Callback to a user-specified number [MS-CBCP section 2.2.3]
    User_Specified_Number = 2

    #: Callback to a pre-specified number [MS-CBCP section 2.2.3]
    Pre_Specified_Number = 3

    #: Callback to any of a list of numbers [draft-gidwani-ppp-callback-cp-00
    #: section 3.2]
    List_of_Numbers = 4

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
    def _missing_(cls, value: int) -> CBCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: Unassigned [MS-CBCP section 2.2.3]
        return cls._unregistered_member(value, 'Unassigned')
