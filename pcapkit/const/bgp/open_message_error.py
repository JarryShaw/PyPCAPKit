# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""BGP OPEN Message Error Subcodes
=====================================

.. module:: pcapkit.const.bgp.open_message_error

This module contains the constant enumeration for **BGP OPEN Message Error Subcodes**,
which is automatically generated from :class:`pcapkit.vendor.bgp.open_message_error.OpenMessageError`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['OpenMessageError']


class OpenMessageError(EnumRegistry, IntEnum):
    """[OpenMessageError] BGP OPEN Message Error Subcodes"""

    #: Unspecific [RFC Errata 4493]
    Unspecific = 0

    #: Unsupported Version Number [:rfc:`4271`]
    Unsupported_Version_Number = 1

    #: Bad Peer AS [:rfc:`4271`]
    Bad_Peer_AS = 2

    #: Bad BGP Identifier [:rfc:`4271`]
    Bad_BGP_Identifier = 3

    #: Unsupported Optional Parameter [:rfc:`4271`]
    Unsupported_Optional_Parameter = 4

    #: [Deprecated] [:rfc:`4271`]
    Deprecated_5 = 5

    #: Unacceptable Hold Time [:rfc:`4271`]
    Unacceptable_Hold_Time = 6

    #: Unsupported Capability [:rfc:`5492`]
    Unsupported_Capability = 7

    #: Deprecated [:rfc:`9234`]
    Deprecated_8 = 8

    #: Deprecated [:rfc:`9234`]
    Deprecated_9 = 9

    #: Deprecated [:rfc:`9234`]
    Deprecated_10 = 10

    #: Role Mismatch [:rfc:`9234`]
    Role_Mismatch = 11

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
    def _missing_(cls, value: int) -> OpenMessageError:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 12 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
