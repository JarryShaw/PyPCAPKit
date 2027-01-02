# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RADIUS Packet Type Codes
==============================

.. module:: pcapkit.const.radius.code

This module contains the constant enumeration for **RADIUS Packet Type Codes**,
which is automatically generated from :class:`pcapkit.vendor.radius.code.Code`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Code']


class Code(EnumRegistry, IntEnum):
    """[Code] RADIUS Packet Type Codes"""

    #: Access-Request [:rfc:`2865`]
    Access_Request = 1

    #: Access-Accept [:rfc:`2865`]
    Access_Accept = 2

    #: Access-Reject [:rfc:`2865`]
    Access_Reject = 3

    #: Accounting-Request [:rfc:`2865`]
    Accounting_Request = 4

    #: Accounting-Response [:rfc:`2865`]
    Accounting_Response = 5

    #: Accounting-Status (now Interim Accounting) [:rfc:`3575`]
    Accounting_Status = 6

    #: Password-Request [:rfc:`3575`]
    Password_Request = 7

    #: Password-Ack [:rfc:`3575`]
    Password_Ack = 8

    #: Password-Reject [:rfc:`3575`]
    Password_Reject = 9

    #: Accounting-Message [:rfc:`3575`]
    Accounting_Message = 10

    #: Access-Challenge [:rfc:`2865`]
    Access_Challenge = 11

    #: Status-Server (experimental) [:rfc:`2865`]
    Status_Server = 12

    #: Status-Client (experimental) [:rfc:`2865`]
    Status_Client = 13

    #: Resource-Free-Request [:rfc:`3575`]
    Resource_Free_Request = 21

    #: Resource-Free-Response [:rfc:`3575`]
    Resource_Free_Response = 22

    #: Resource-Query-Request [:rfc:`3575`]
    Resource_Query_Request = 23

    #: Resource-Query-Response [:rfc:`3575`]
    Resource_Query_Response = 24

    #: Alternate-Resource-Reclaim-Request [:rfc:`3575`]
    Alternate_Resource_Reclaim_Request = 25

    #: NAS-Reboot-Request [:rfc:`3575`]
    NAS_Reboot_Request = 26

    #: NAS-Reboot-Response [:rfc:`3575`]
    NAS_Reboot_Response = 27

    #: Reserved
    Reserved_28 = 28

    #: Next-Passcode [:rfc:`3575`]
    Next_Passcode = 29

    #: New-Pin [:rfc:`3575`]
    New_Pin = 30

    #: Terminate-Session [:rfc:`3575`]
    Terminate_Session = 31

    #: Password-Expired [:rfc:`3575`]
    Password_Expired = 32

    #: Event-Request [:rfc:`3575`]
    Event_Request = 33

    #: Event-Response [:rfc:`3575`]
    Event_Response = 34

    #: Disconnect-Request [:rfc:`3575`][:rfc:`5176`]
    Disconnect_Request = 40

    #: Disconnect-ACK [:rfc:`3575`][:rfc:`5176`]
    Disconnect_ACK = 41

    #: Disconnect-NAK [:rfc:`3575`][:rfc:`5176`]
    Disconnect_NAK = 42

    #: CoA-Request [:rfc:`3575`][:rfc:`5176`]
    CoA_Request = 43

    #: CoA-ACK [:rfc:`3575`][:rfc:`5176`]
    CoA_ACK = 44

    #: CoA-NAK [:rfc:`3575`][:rfc:`5176`]
    CoA_NAK = 45

    #: IP-Address-Allocate [:rfc:`3575`]
    IP_Address_Allocate = 50

    #: IP-Address-Release [:rfc:`3575`]
    IP_Address_Release = 51

    #: Protocol-Error [:rfc:`7930`]
    Protocol_Error = 52

    #: Reserved [:rfc:`3575`]
    Reserved_254 = 254

    #: Reserved [:rfc:`3575`]
    Reserved_255 = 255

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
    def _missing_(cls, value: int) -> Code:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 35 <= value <= 39:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 46 <= value <= 49:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 53 <= value <= 249:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 250 <= value <= 253:
            #: Experimental Use [:rfc:`3575`]
            return cls._unregistered_member(value, 'Experimental_Use')
        return cls._unregistered_member(value, 'Unassigned')
