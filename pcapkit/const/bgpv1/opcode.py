# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP-1 NOTIFICATION Opcodes
================================

.. module:: pcapkit.const.bgpv1.opcode

This module contains the constant enumeration for **BGP-1 NOTIFICATION Opcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgpv1.opcode.Opcode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Opcode']


class Opcode(EnumRegistry, IntEnum):
    """[Opcode] BGP-1 NOTIFICATION Opcodes [RFC 1105]"""

    #: link type error in open [:rfc:`1105`]
    link_type_error_in_open = 1

    #: unknown authentication code [:rfc:`1105`]
    unknown_authentication_code = 2

    #: authentication failure [:rfc:`1105`]
    authentication_failure = 3

    #: update error [:rfc:`1105`]
    update_error = 4

    #: connection out of sync [:rfc:`1105`]
    connection_out_of_sync = 5

    #: invalid message length [:rfc:`1105`]
    invalid_message_length = 6

    #: invalid message type [:rfc:`1105`]
    invalid_message_type = 7

    #: invalid version number [:rfc:`1105`]
    invalid_version_number = 8

    #: invalid AS field in OPEN [:rfc:`1105`]
    invalid_AS_field_in_OPEN = 9

    #: BGP Cease [:rfc:`1105`]
    BGP_Cease = 10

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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Opcode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        #: undefined, which no NOTIFICATION names [:rfc:`1105#section-3.5`]
        return cls._unregistered_member(value, 'Unassigned')
