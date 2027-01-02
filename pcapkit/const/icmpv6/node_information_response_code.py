# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""ICMPv6 Node Information Response Codes
============================================

.. module:: pcapkit.const.icmpv6.node_information_response_code

This module contains the constant enumeration for **ICMPv6 Node Information Response Codes**,
which is automatically generated from :class:`pcapkit.vendor.icmpv6.node_information_response_code.NodeInformationResponseCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['NodeInformationResponseCode']


class NodeInformationResponseCode(EnumRegistry, IntEnum):
    """[NodeInformationResponseCode] ICMPv6 Node Information Response Codes [:rfc:`4620`]"""

    #: A successful reply.  The Reply Data field may or may not be empty.
    #: [:rfc:`4620`]
    A_successful_reply_The_Reply_Data_field_may_or_may_not_be_empty = 0

    #: The Responder refuses to supply the answer.  The Reply Data field will be
    #: empty. [:rfc:`4620`]
    The_Responder_refuses_to_supply_the_answer_The_Reply_Data_field_will_be_empty = 1

    #: The Qtype of the Query is unknown to the Responder.  The Reply Data field
    #: will be empty. [:rfc:`4620`]
    The_Qtype_of_the_Query_is_unknown_to_the_Responder_The_Reply_Data_field_will_be_empty = 2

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
    def _missing_(cls, value: int) -> NodeInformationResponseCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
