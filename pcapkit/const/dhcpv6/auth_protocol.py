# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCP Authentication Protocol Name Space Values
====================================================

.. module:: pcapkit.const.dhcpv6.auth_protocol

This module contains the constant enumeration for **DHCP Authentication Protocol Name Space Values**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.auth_protocol.AuthProtocol`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AuthProtocol']


class AuthProtocol(EnumRegistry, IntEnum):
    """[AuthProtocol] DHCP Authentication Protocol Name Space Values"""

    #: configuration token [:rfc:`3118`]
    configuration_token = 0

    #: delayed authentication [:rfc:`3118`]
    delayed_authentication = 1

    #: Delayed Authentication (Obsolete) [:rfc:`9915`]
    Delayed_Authentication = 2

    #: Reconfigure Key [:rfc:`9915`]
    Reconfigure_Key = 3

    #: Split-horizon DNS [:rfc:`9704`]
    Split_horizon_DNS = 4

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
    def _missing_(cls, value: int) -> AuthProtocol:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
