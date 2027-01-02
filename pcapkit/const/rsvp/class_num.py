# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Class Names, Class Numbers, and Class Types
======================================================

.. module:: pcapkit.const.rsvp.class_num

This module contains the constant enumeration for **RSVP Class Names, Class Numbers, and Class Types**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.class_num.ClassNum`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ClassNum']


class ClassNum(EnumRegistry, IntEnum):
    """[ClassNum] RSVP Class Names, Class Numbers, and Class Types"""

    #: NULL [:rfc:`2205`]
    NULL = 0

    #: SESSION [:rfc:`2205`]
    SESSION = 1

    #: unassigned
    unassigned_2 = 2

    #: RSVP_HOP [:rfc:`2205`]
    RSVP_HOP = 3

    #: INTEGRITY [:rfc:`2205`]
    INTEGRITY = 4

    #: TIME_VALUES [:rfc:`2205`]
    TIME_VALUES = 5

    #: ERROR_SPEC [:rfc:`2205`]
    ERROR_SPEC = 6

    #: SCOPE [:rfc:`2205`]
    SCOPE = 7

    #: STYLE [:rfc:`2205`]
    STYLE = 8

    #: FLOWSPEC [:rfc:`2205`]
    FLOWSPEC = 9

    #: FILTER_SPEC [:rfc:`2205`]
    FILTER_SPEC = 10

    #: SENDER_TEMPLATE [:rfc:`2205`]
    SENDER_TEMPLATE = 11

    #: SENDER_TSPEC [:rfc:`2205`]
    SENDER_TSPEC = 12

    #: ADSPEC [:rfc:`2205`]
    ADSPEC = 13

    #: POLICY_DATA [:rfc:`2205`]
    POLICY_DATA = 14

    #: RESV_CONFIRM [:rfc:`2205`]
    RESV_CONFIRM = 15

    #: RSVP_LABEL [:rfc:`3209`]
    RSVP_LABEL = 16

    #: HOP_COUNT [Bruce Davie]
    HOP_COUNT = 17

    #: STRICT_SOURCE_ROUTE [Fred Baker]
    STRICT_SOURCE_ROUTE = 18

    #: LABEL_REQUEST [:rfc:`3209`]
    LABEL_REQUEST = 19

    #: EXPLICIT_ROUTE [:rfc:`3209`]
    EXPLICIT_ROUTE = 20

    #: ROUTE_RECORD                           (also known as RECORD_ROUTE)
    #: [:rfc:`3209`]
    ROUTE_RECORD = 21

    #: HELLO [:rfc:`3209`]
    HELLO = 22

    #: MESSAGE_ID [:rfc:`2961`]
    MESSAGE_ID = 23

    #: MESSAGE_ID_ACK [:rfc:`2961`]
    MESSAGE_ID_ACK = 24

    #: MESSAGE_ID_LIST [:rfc:`2961`]
    MESSAGE_ID_LIST = 25

    #: DIAGNOSTIC [:rfc:`2745`]
    DIAGNOSTIC = 30

    #: ROUTE [:rfc:`2745`]
    ROUTE = 31

    #: DIAG_RESPONSE [:rfc:`2745`]
    DIAG_RESPONSE = 32

    #: DIAG_SELECT [:rfc:`2745`]
    DIAG_SELECT = 33

    #: RECOVERY_LABEL [:rfc:`3473`]
    RECOVERY_LABEL = 34

    #: UPSTREAM_LABEL [:rfc:`3473`]
    UPSTREAM_LABEL = 35

    #: LABEL_SET [:rfc:`3473`]
    LABEL_SET = 36

    #: PROTECTION [:rfc:`3473`]
    PROTECTION = 37

    #: PRIMARY_PATH_ROUTE [:rfc:`4872`]
    PRIMARY_PATH_ROUTE = 38

    #: DSBM IP ADDRESS [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager):
    #: Protocol for RSVP-based Admission Control over IEEE 802-style networks",
    #: Internet Draft, November 1997.]
    DSBM_IP_ADDRESS = 42

    #: SBM_PRIORITY [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol
    #: for RSVP-based Admission Control over IEEE 802-style networks", Internet
    #: Draft, November 1997.]
    SBM_PRIORITY = 43

    #: DSBM TIMER INTERVALS [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager):
    #: Protocol for RSVP-based Admission Control over IEEE 802-style networks",
    #: Internet Draft, November 1997.]
    DSBM_TIMER_INTERVALS = 44

    #: SBM_INFO [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol for
    #: RSVP-based Admission Control over IEEE 802-style networks", Internet Draft,
    #: November 1997.]
    SBM_INFO = 45

    #: S2L_SUB_LSP [:rfc:`4875`]
    S2L_SUB_LSP = 50

    #: DETOUR [:rfc:`4090`]
    DETOUR = 63

    #: CHALLENGE [:rfc:`2747`]
    CHALLENGE = 64

    #: DIFF-SERV [:rfc:`3270`]
    DIFF_SERV = 65

    #: CLASSTYPE [:rfc:`4124`]
    CLASSTYPE = 66

    #: LSP_REQUIRED_ATTRIBUTES [:rfc:`5420`]
    LSP_REQUIRED_ATTRIBUTES = 67

    #: UPSTREAM_FLOWSPEC [:rfc:`6387`]
    UPSTREAM_FLOWSPEC = 120

    #: UPSTREAM_TSPEC [:rfc:`6387`]
    UPSTREAM_TSPEC = 121

    #: UPSTREAM_ADSPEC [:rfc:`6387`]
    UPSTREAM_ADSPEC = 122

    #: NODE_CHAR [:rfc:`2746`]
    NODE_CHAR = 128

    #: SUGGESTED_LABEL [:rfc:`3473`]
    SUGGESTED_LABEL = 129

    #: ACCEPTABLE_LABEL_SET [:rfc:`3473`]
    ACCEPTABLE_LABEL_SET = 130

    #: RESTART_CAP [:rfc:`3473`]
    RESTART_CAP = 131

    #: SESSION-OF-INTEREST [:rfc:`4860`]
    SESSION_OF_INTEREST = 132

    #: LINK_CAPABILITY [:rfc:`4974`]
    LINK_CAPABILITY = 133

    #: Capability Object [:rfc:`5063`]
    Capability_Object = 134

    #: CONDITIONS [:rfc:`9705`]
    CONDITIONS = 135

    #: RSVP_HOP_L2 [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol
    #: for RSVP-based Admission Control over IEEE 802-style networks", Internet
    #: Draft, November 1997.]
    RSVP_HOP_L2 = 161

    #: LAN_NHOP_L2 [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol
    #: for RSVP-based Admission Control over IEEE 802-style networks", Internet
    #: Draft, November 1997.]
    LAN_NHOP_L2 = 162

    #: LAN_NHOP_L3 [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol
    #: for RSVP-based Admission Control over IEEE 802-style networks", Internet
    #: Draft, November 1997.]
    LAN_NHOP_L3 = 163

    #: LAN_LOOPBACK [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol
    #: for RSVP-based Admission Control over IEEE 802-style networks", Internet
    #: Draft, November 1997.]
    LAN_LOOPBACK = 164

    #: TCLASS [Yavatkar, R., et al, "SBM (Subnet Bandwidth Manager): Protocol for
    #: RSVP-based Admission Control over IEEE 802-style networks", Internet Draft,
    #: November 1997.]
    TCLASS = 165

    #: SESSION_ASSOC [:rfc:`2746`]
    SESSION_ASSOC = 192

    #: LSP_TUNNEL_INTERFACE_ID [:rfc:`3477`]
    LSP_TUNNEL_INTERFACE_ID = 193

    #: USER_ERROR_SPEC [:rfc:`5284`]
    USER_ERROR_SPEC = 194

    #: NOTIFY_REQUEST [:rfc:`3473`]
    NOTIFY_REQUEST = 195

    #: ADMIN_STATUS [:rfc:`3473`]
    ADMIN_STATUS = 196

    #: LSP_ATTRIBUTES [:rfc:`5420`]
    LSP_ATTRIBUTES = 197

    #: ALARM_SPEC [:rfc:`4783`]
    ALARM_SPEC = 198

    #: ASSOCIATION [:rfc:`4872`]
    ASSOCIATION = 199

    #: SECONDARY_EXPLICIT_ROUTE [:rfc:`4873`]
    SECONDARY_EXPLICIT_ROUTE = 200

    #: SECONDARY_RECORD_ROUTE [:rfc:`4873`]
    SECONDARY_RECORD_ROUTE = 201

    #: CALL ATTRIBUTES [:rfc:`6001`]
    CALL_ATTRIBUTES = 202

    #: REVERSE_LSP [:rfc:`7551`]
    REVERSE_LSP = 203

    #: S2L_SUB_LSP_FRAG [:rfc:`8149`]
    S2L_SUB_LSP_FRAG = 204

    #: FAST_REROUTE [:rfc:`4090`]
    FAST_REROUTE = 205

    #: Unassigned
    Unassigned_206 = 206

    #: SESSION_ATTRIBUTE [:rfc:`3209`]
    SESSION_ATTRIBUTE = 207

    #: Unassigned
    Unassigned_224 = 224

    #: DCLASS [:rfc:`2996`]
    DCLASS = 225

    #: PACKETCABLE EXTENSIONS [Anon, "PacketCable Dynamic Quality-of-Service
    #: Specification", PKT-SP-DQOS-O01-991201, date unknown.]
    PACKETCABLE_EXTENSIONS = 226

    #: ATM_SERVICECLASS [:rfc:`3496`]
    ATM_SERVICECLASS = 227

    #: CALL_OPS (ASON) [:rfc:`3474`]
    CALL_OPS = 228

    #: GENERALIZED_UNI [:rfc:`3476`]
    GENERALIZED_UNI = 229

    #: CALL_ID [:rfc:`3474`]
    CALL_ID = 230

    #: 3GPP2_Object [Kuntal Chowdury]
    ClassNum_3GPP2_Object = 231

    #: EXCLUDE_ROUTE [:rfc:`4874`]
    EXCLUDE_ROUTE = 232

    #: PCN [:rfc:`7417`]
    PCN = 248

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
    def _missing_(cls, value: int) -> ClassNum:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 26 <= value <= 29:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 39 <= value <= 41:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 46 <= value <= 49:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 51 <= value <= 62:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 68 <= value <= 119:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 123 <= value <= 127:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 136 <= value <= 160:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 166 <= value <= 191:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 208 <= value <= 223:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 233 <= value <= 247:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 249 <= value <= 251:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 252 <= value <= 255:
            #: Reserved for Private Use [:rfc:`3936`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
