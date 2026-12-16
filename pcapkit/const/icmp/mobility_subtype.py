# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Experimental Mobility Protocol Subtypes
=============================================

.. module:: pcapkit.const.icmp.mobility_subtype

This module contains the constant enumeration for **Experimental Mobility Protocol Subtypes**,
which is automatically generated from :class:`pcapkit.vendor.icmp.mobility_subtype.MobilitySubtype`.

"""

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MobilitySubtype']


class MobilitySubtype(EnumRegistry, IntEnum):
    """[MobilitySubtype] Experimental Mobility Protocol Subtypes [:rfc:`4065`]"""

    #: Candidate Access Router Discovery [:rfc:`4066#section-5.1.1`]
    CARD = 0

    #: Context Transfer Protocol [:rfc:`4067#section-3.2`]
    CXTP = 1

    #: Router Solicitation for Proxy Advertisement [:rfc:`4068#section-6.1.1`]
    RtSolPr = 2

    #: Proxy Router Advertisement [:rfc:`4068#section-6.1.2`]
    PrRtAdv = 3

    #: Handover Initiate [:rfc:`4068#section-6.2.1`]
    HI = 4

    #: Handover Acknowledge [:rfc:`4068#section-6.2.2`]
    HAck = 5

    @classmethod
    def _validate_value(cls, value: 'Any') -> 'None':
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` refuses exactly the
        values :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuses, in the
        same words (:issue:`1816`).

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
    def _missing_(cls, value: 'int') -> 'MobilitySubtype':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
