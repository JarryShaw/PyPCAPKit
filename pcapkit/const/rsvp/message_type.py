# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Message Types
========================

.. module:: pcapkit.const.rsvp.message_type

This module contains the constant enumeration for **RSVP Message Types**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.message_type.MessageType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MessageType']


class MessageType(EnumRegistry, IntEnum):
    """[MessageType] RSVP Message Types"""

    #: Reserved
    Reserved_0 = 0

    #: Path [:rfc:`2205`]
    Path = 1

    #: Resv [:rfc:`2205`]
    Resv = 2

    #: PathErr [:rfc:`2205`]
    PathErr = 3

    #: ResvErr [:rfc:`2205`]
    ResvErr = 4

    #: PathTear [:rfc:`2205`]
    PathTear = 5

    #: ResvTear [:rfc:`2205`]
    ResvTear = 6

    #: ResvConf [:rfc:`2205`]
    ResvConf = 7

    #: DREQ [:rfc:`2745`]
    DREQ = 8

    #: DREP [:rfc:`2745`]
    DREP = 9

    #: ResvTearConfirm [Fred Baker]
    ResvTearConfirm = 10

    #: Unassigned
    Unassigned_11 = 11

    #: Bundle [:rfc:`2961`]
    Bundle = 12

    #: ACK [:rfc:`2961`]
    ACK = 13

    #: Reserved
    Reserved_14 = 14

    #: Srefresh [:rfc:`2961`]
    Srefresh = 15

    #: Hello [:rfc:`3209`]
    Hello = 20

    #: Notify Message [:rfc:`3473`]
    Notify_Message = 21

    #: Integrity Challenge [:rfc:`2747`][:rfc:`3097`]
    Integrity_Challenge = 25

    #: Integrity Response [:rfc:`2747`][:rfc:`3097`]
    Integrity_Response = 26

    #: RecoveryPath [:rfc:`5063`]
    RecoveryPath = 30

    #: DSBM_willing [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): A
    #: Proposal for Admission Control over IEEE 802-style networks", Internet
    #: Draft, July 1997.]
    DSBM_willing = 66

    #: I_AM_DSBM [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): A Proposal
    #: for Admission Control over IEEE 802-style networks", Internet Draft, July
    #: 1997.]
    I_AM_DSBM = 67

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
    def _missing_(cls, value: int) -> MessageType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 16 <= value <= 19:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 22 <= value <= 24:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 27 <= value <= 29:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 31 <= value <= 65:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 68 <= value <= 255:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
