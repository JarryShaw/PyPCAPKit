# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""MPTCP MP_TCPRST Reason Codes
==================================

.. module:: pcapkit.const.tcp.mp_tcprst_reason

This module contains the constant enumeration for **MPTCP MP_TCPRST Reason Codes**,
which is automatically generated from :class:`pcapkit.vendor.tcp.mp_tcprst_reason.MPTCPRSTReason`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MPTCPRSTReason']


class MPTCPRSTReason(EnumRegistry, IntEnum):
    """[MPTCPRSTReason] MPTCP MP_TCPRST Reason Codes [:rfc:`8684`]"""

    #: Unspecified error [:rfc:`8684#section-3.6`]
    Unspecified_error = 0x00

    #: MPTCP-specific error [:rfc:`8684#section-3.6`]
    MPTCP_specific_error = 0x01

    #: Lack of resources [:rfc:`8684#section-3.6`]
    Lack_of_resources = 0x02

    #: Administratively prohibited [:rfc:`8684#section-3.6`]
    Administratively_prohibited = 0x03

    #: Too much outstanding data [:rfc:`8684#section-3.6`]
    Too_much_outstanding_data = 0x04

    #: Unacceptable performance [:rfc:`8684#section-3.6`]
    Unacceptable_performance = 0x05

    #: Middlebox interference [:rfc:`8684#section-3.6`]
    Middlebox_interference = 0x06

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
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> MPTCPRSTReason:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x00 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0x07 <= value <= 0xff:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
