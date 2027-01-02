# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCPv6 NTP Time Source Suboptions
=======================================

.. module:: pcapkit.const.dhcpv6.ntp_suboption

This module contains the constant enumeration for **DHCPv6 NTP Time Source Suboptions**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.ntp_suboption.NTPSuboption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['NTPSuboption']


class NTPSuboption(EnumRegistry, IntEnum):
    """[NTPSuboption] DHCPv6 NTP Time Source Suboptions"""

    #: NTP_SUBOPTION_SRV_ADDR [:rfc:`5908`]
    NTP_SUBOPTION_SRV_ADDR = 1

    #: NTP_SUBOPTION_MC_ADDR [:rfc:`5908`]
    NTP_SUBOPTION_MC_ADDR = 2

    #: NTP_SUBOPTION_SRV_FQDN [:rfc:`5908`]
    NTP_SUBOPTION_SRV_FQDN = 3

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
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> NTPSuboption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
