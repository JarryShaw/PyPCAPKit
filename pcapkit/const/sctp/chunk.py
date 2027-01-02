# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""SCTP Chunk Types
======================

.. module:: pcapkit.const.sctp.chunk

This module contains the constant enumeration for **SCTP Chunk Types**,
which is automatically generated from :class:`pcapkit.vendor.sctp.chunk.Chunk`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Chunk']


class Chunk(EnumRegistry, IntEnum):
    """[Chunk] SCTP Chunk Types"""

    #: Payload Data (DATA) [:rfc:`9260`]
    Payload_Data = 0

    #: Initiation (INIT) [:rfc:`9260`]
    Initiation = 1

    #: Initiation Acknowledgement (INIT ACK) [:rfc:`9260`]
    Initiation_Acknowledgement = 2

    #: Selective Acknowledgement (SACK) [:rfc:`9260`]
    Selective_Acknowledgement = 3

    #: Heartbeat Request (HEARTBEAT) [:rfc:`9260`]
    Heartbeat_Request = 4

    #: Heartbeat Acknowledgement (HEARTBEAT ACK) [:rfc:`9260`]
    Heartbeat_Acknowledgement = 5

    #: Abort (ABORT) [:rfc:`9260`]
    Abort = 6

    #: Shutdown (SHUTDOWN) [:rfc:`9260`]
    Shutdown = 7

    #: Shutdown Acknowledgement (SHUTDOWN ACK) [:rfc:`9260`]
    Shutdown_Acknowledgement = 8

    #: Operation Error (ERROR) [:rfc:`9260`]
    Operation_Error = 9

    #: State Cookie (COOKIE ECHO) [:rfc:`9260`]
    State_Cookie = 10

    #: Cookie Acknowledgement (COOKIE ACK) [:rfc:`9260`]
    Cookie_Acknowledgement = 11

    #: Reserved for Explicit Congestion Notification Echo (ECNE) [:rfc:`9260`]
    Reserved_for_Explicit_Congestion_Notification_Echo = 12

    #: Reserved for Congestion Window Reduced (CWR) [:rfc:`9260`]
    Reserved_for_Congestion_Window_Reduced = 13

    #: Shutdown Complete (SHUTDOWN COMPLETE) [:rfc:`9260`]
    Shutdown_Complete = 14

    #: Authentication Chunk (AUTH) [:rfc:`4895`]
    Authentication_Chunk = 15

    #: Reserved for IETF-defined Chunk Extensions [:rfc:`9260`]
    Reserved_for_IETF_defined_Chunk_Extensions_63 = 63

    #: Payload Data supporting Interleaving (I-DATA) [:rfc:`8260`]
    Payload_Data_supporting_Interleaving = 64

    #: DTLS (TEMPORARY - registered 2026-02-20, expires 2027-02-20)
    #: [draft-ietf-tsvwg-sctp-dtls-chunk-01]
    DTLS = 65

    #: Reserved for IETF-defined Chunk Extensions [:rfc:`9260`]
    Reserved_for_IETF_defined_Chunk_Extensions_127 = 127

    #: Address Configuration Acknowledgment (ASCONF-ACK) [:rfc:`5061`]
    Address_Configuration_Acknowledgment = 128

    #: Unassigned
    Unassigned_129 = 129

    #: Re-configuration Chunk (RE-CONFIG) [:rfc:`6525`]
    Re_configuration_Chunk = 130

    #: Unassigned
    Unassigned_131 = 131

    #: Padding Chunk (PAD) [:rfc:`4820`]
    Padding_Chunk = 132

    #: Reserved for IETF-defined Chunk Extensions [:rfc:`9260`]
    Reserved_for_IETF_defined_Chunk_Extensions_191 = 191

    #: Forward TSN [:rfc:`3758`]
    Forward_TSN = 192

    #: Address Configuration Change Chunk (ASCONF) [:rfc:`5061`]
    Address_Configuration_Change_Chunk = 193

    #: I-FORWARD-TSN [:rfc:`8260`]
    I_FORWARD_TSN = 194

    #: Reserved for IETF-defined Chunk Extensions [:rfc:`9260`]
    Reserved_for_IETF_defined_Chunk_Extensions_255 = 255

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
    def _missing_(cls, value: int) -> Chunk:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 16 <= value <= 62:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 66 <= value <= 126:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 133 <= value <= 190:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 195 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
