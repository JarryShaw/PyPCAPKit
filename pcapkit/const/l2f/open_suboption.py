# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""L2F_OPEN Sub-Options
==========================

.. module:: pcapkit.const.l2f.open_suboption

This module contains the constant enumeration for **L2F_OPEN Sub-Options**,
which is automatically generated from :class:`pcapkit.vendor.l2f.open_suboption.OpenSuboption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['OpenSuboption']


class OpenSuboption(EnumRegistry, IntEnum):
    """[OpenSuboption] L2F_OPEN Sub-Options [:rfc:`2341`]"""

    #: Name received from client [:rfc:`2341`]
    L2F_OPEN_NAME = 0x01

    #: Challenge client received [:rfc:`2341`]
    L2F_OPEN_CHAL = 0x02

    #: Challenge response from client [:rfc:`2341`]
    L2F_OPEN_RESP = 0x03

    #: LCP CONFACK accepted from client [:rfc:`2341`]
    L2F_ACK_LCP1 = 0x04

    #: LCP CONFACK sent to client [:rfc:`2341`]
    L2F_ACK_LCP2 = 0x05

    #: Type of authentication used [:rfc:`2341`]
    L2F_OPEN_TYPE = 0x06

    #: ID associated with authentication [:rfc:`2341`]
    L2F_OPEN_ID = 0x07

    #: First LCP CONFREQ from client [:rfc:`2341`]
    L2F_REQ_LCP0 = 0x08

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
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> OpenSuboption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
