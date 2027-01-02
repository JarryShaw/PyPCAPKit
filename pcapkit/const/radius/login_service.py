# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 15, Login-Service
===================================================

.. module:: pcapkit.const.radius.login_service

This module contains the constant enumeration for **Values for RADIUS Attribute 15, Login-Service**,
which is automatically generated from :class:`pcapkit.vendor.radius.login_service.LoginService`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['LoginService']


class LoginService(EnumRegistry, IntEnum):
    """[LoginService] Values for RADIUS Attribute 15, Login-Service"""

    #: Telnet
    Telnet = 0

    #: Rlogin
    Rlogin = 1

    #: TCP Clear
    TCP_Clear = 2

    #: PortMaster (proprietary)
    PortMaster = 3

    #: LAT
    LAT = 4

    #: X25-PAD
    X25_PAD = 5

    #: X25-T3POS
    X25_T3POS = 6

    #: Unassigned
    Unassigned_7 = 7

    #: TCP Clear Quiet (suppresses any NAS-generated connect string)
    TCP_Clear_Quiet = 8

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> LoginService:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
