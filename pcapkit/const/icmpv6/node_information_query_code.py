# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMPv6 Node Information Query Codes
=========================================

.. module:: pcapkit.const.icmpv6.node_information_query_code

This module contains the constant enumeration for **ICMPv6 Node Information Query Codes**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.node_information_query_code.NodeInformationQueryCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['NodeInformationQueryCode']


class NodeInformationQueryCode(EnumRegistry, IntEnum):
    """[NodeInformationQueryCode] ICMPv6 Node Information Query Codes [:rfc:`4620`]"""

    #: The Data field contains an IPv6 address which is the Subject of this Query.
    #: [:rfc:`4620`]
    The_Data_field_contains_an_IPv6_address_which_is_the_Subject_of_this_Query = 0

    #: The Data field contains a name which is the Subject of this Query, or is
    #: empty, as in the case of a NOOP. [:rfc:`4620`]
    The_Data_field_contains_a_name_which_is_the_Subject_of_this_Query_or_is_empty_as_in_the_case_of_a_NOOP = 1

    #: The Data field contains an IPv4 address which is the Subject of this Query.
    #: [:rfc:`4620`]
    The_Data_field_contains_an_IPv4_address_which_is_the_Subject_of_this_Query = 2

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
    def _missing_(cls, value: int) -> NodeInformationQueryCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
