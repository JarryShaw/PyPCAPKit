# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""SCTP Error Cause Codes
============================

.. module:: pcapkit.const.sctp.cause_code

This module contains the constant enumeration for **SCTP Error Cause Codes**,
which is automatically generated from :class:`pcapkit.vendor.sctp.cause_code.CauseCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['CauseCode']


class CauseCode(EnumRegistry, IntEnum):
    """[CauseCode] SCTP Error Cause Codes"""

    #: Invalid Stream Identifier [:rfc:`9260`]
    Invalid_Stream_Identifier = 1

    #: Missing Mandatory Parameter [:rfc:`9260`]
    Missing_Mandatory_Parameter = 2

    #: Stale Cookie [:rfc:`9260`]
    Stale_Cookie = 3

    #: Out of Resource [:rfc:`9260`]
    Out_of_Resource = 4

    #: Unresolvable Address [:rfc:`9260`]
    Unresolvable_Address = 5

    #: Unrecognized Chunk Type [:rfc:`9260`]
    Unrecognized_Chunk_Type = 6

    #: Invalid Mandatory Parameter [:rfc:`9260`]
    Invalid_Mandatory_Parameter = 7

    #: Unrecognized Parameters [:rfc:`9260`]
    Unrecognized_Parameters = 8

    #: No User Data [:rfc:`9260`]
    No_User_Data = 9

    #: Cookie Received While Shutting Down [:rfc:`9260`]
    Cookie_Received_While_Shutting_Down = 10

    #: Restart of an Association with New Addresses [:rfc:`9260`]
    Restart_of_an_Association_with_New_Addresses = 11

    #: User-Initiated Abort [:rfc:`9260`]
    User_Initiated_Abort = 12

    #: Protocol Violation [:rfc:`9260`]
    Protocol_Violation = 13

    #: Missing DTLS Chunk Support (TEMPORARY - registered 2026-08-13, expires
    #: 2027-08-13) [draft-ietf-tsvwg-sctp-dtls-chunk-04]
    Missing_DTLS_Chunk_Support = 100

    #: No Common DTLS Key Management Method (TEMPORARY - registered 2026-08-13,
    #: expires 2027-08-13) [draft-ietf-tsvwg-sctp-dtls-chunk-04]
    No_Common_DTLS_Key_Management_Method = 101

    #: DTLS Key Management Tie Breaker Collision (TEMPORARY - registered
    #: 2026-08-13, expires 2027-08-13) [draft-ietf-tsvwg-sctp-dtls-chunk-04]
    DTLS_Key_Management_Tie_Breaker_Collision = 102

    #: Incompatible DTLS Key Management Roles (TEMPORARY - registered 2026-08-13,
    #: expires 2027-08-13) [draft-ietf-tsvwg-sctp-dtls-chunk-04]
    Incompatible_DTLS_Key_Management_Roles = 103

    #: Request to Delete Last Remaining IP Address [:rfc:`5061`]
    Request_to_Delete_Last_Remaining_IP_Address = 160

    #: Operation Refused Due to Resource Shortage [:rfc:`5061`]
    Operation_Refused_Due_to_Resource_Shortage = 161

    #: Request to Delete Source IP Address [:rfc:`5061`]
    Request_to_Delete_Source_IP_Address = 162

    #: Association Aborted due to illegal ASCONF-ACK [:rfc:`5061`]
    Association_Aborted_due_to_illegal_ASCONF_ACK = 163

    #: Request refused - no authorization [:rfc:`5061`]
    Request_refused_no_authorization = 164

    #: Unsupported HMAC Identifier [:rfc:`4895`]
    Unsupported_HMAC_Identifier = 261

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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> CauseCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 14 <= value <= 99:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 104 <= value <= 159:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 165 <= value <= 260:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 262 <= value <= 65535:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
