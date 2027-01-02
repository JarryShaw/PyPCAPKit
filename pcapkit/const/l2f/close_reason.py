# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""L2F_CLOSE Reasons
=======================

.. module:: pcapkit.const.l2f.close_reason

This module contains the constant enumeration for **L2F_CLOSE Reasons**,
which is automatically generated from :class:`pcapkit.vendor.l2f.close_reason.CloseReason`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntFlag

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['CloseReason']


class CloseReason(EnumRegistry, IntFlag):
    """[CloseReason] L2F_CLOSE Reasons [:rfc:`2341`]"""

    #: Authentication failed [:rfc:`2341`]
    Authentication_failed = 0x00000001

    #: Out of resources [:rfc:`2341`]
    Out_of_resources = 0x00000002

    #: Administrative intervention [:rfc:`2341`]
    Administrative_intervention = 0x00000004

    #: User quota exceeded [:rfc:`2341`]
    User_quota_exceeded = 0x00000008

    #: Protocol error [:rfc:`2341`]
    Protocol_error = 0x00000010

    #: Unknown user [:rfc:`2341`]
    Unknown_user = 0x00000020

    #: Incorrect password [:rfc:`2341`]
    Incorrect_password = 0x00000040

    #: PPP configuration incompatible [:rfc:`2341`]
    PPP_configuration_incompatible = 0x00000080

    #: Wrong multilink PPP destination [:rfc:`2341`]
    Wrong_multilink_PPP_destination = 0x00000100

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`).

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> CloseReason:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
