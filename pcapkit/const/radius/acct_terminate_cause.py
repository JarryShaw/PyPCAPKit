# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Values for RADIUS Attribute 49, Acct-Terminate-Cause
==========================================================

.. module:: pcapkit.const.radius.acct_terminate_cause

This module contains the constant enumeration for **Values for RADIUS Attribute 49, Acct-Terminate-Cause**,
which is automatically generated from :class:`pcapkit.vendor.radius.acct_terminate_cause.AcctTerminateCause`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AcctTerminateCause']


class AcctTerminateCause(EnumRegistry, IntEnum):
    """[AcctTerminateCause] Values for RADIUS Attribute 49, Acct-Terminate-Cause"""

    #: User Request [:rfc:`2866`]
    User_Request = 1

    #: Lost Carrier [:rfc:`2866`]
    Lost_Carrier = 2

    #: Lost Service [:rfc:`2866`]
    Lost_Service = 3

    #: Idle Timeout [:rfc:`2866`]
    Idle_Timeout = 4

    #: Session Timeout [:rfc:`2866`]
    Session_Timeout = 5

    #: Admin Reset [:rfc:`2866`]
    Admin_Reset = 6

    #: Admin Reboot [:rfc:`2866`]
    Admin_Reboot = 7

    #: Port Error [:rfc:`2866`]
    Port_Error = 8

    #: NAS Error [:rfc:`2866`]
    NAS_Error = 9

    #: NAS Request [:rfc:`2866`]
    NAS_Request = 10

    #: NAS Reboot [:rfc:`2866`]
    NAS_Reboot = 11

    #: Port Unneeded [:rfc:`2866`]
    Port_Unneeded = 12

    #: Port Preempted [:rfc:`2866`]
    Port_Preempted = 13

    #: Port Suspended [:rfc:`2866`]
    Port_Suspended = 14

    #: Service Unavailable [:rfc:`2866`]
    Service_Unavailable = 15

    #: Callback [:rfc:`2866`]
    Callback = 16

    #: User Error [:rfc:`2866`]
    User_Error = 17

    #: Host Request [:rfc:`2866`]
    Host_Request = 18

    #: Supplicant Restart [:rfc:`3580`]
    Supplicant_Restart = 19

    #: Reauthentication Failure [:rfc:`3580`]
    Reauthentication_Failure = 20

    #: Port Reinitialized [:rfc:`3580`]
    Port_Reinitialized = 21

    #: Port Administratively Disabled [:rfc:`3580`]
    Port_Administratively_Disabled = 22

    #: Lost Power [Ramprasad Golla]
    Lost_Power = 23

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
    def _missing_(cls, value: int) -> AcctTerminateCause:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
