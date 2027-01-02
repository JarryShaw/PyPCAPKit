# -*- coding: utf-8 -*-
"""constants for RSVP protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.rsvp.class_num import ClassNum as Enum_ClassNum
from pcapkit.const.rsvp.error_code import ErrorCode as Enum_ErrorCode
from pcapkit.const.rsvp.intserv_parameter import IntServParameter as Enum_IntServParameter

__all__ = ['RSVP_VERSION', 'RSVP_HEADER_LENGTH', 'RSVP_OBJECT_HEADER_LENGTH', 'RSVP_MAX_PRIORITY',
           'RSVP_INTSERV_VERSION']

#: Version of RSVP the common header carries (:rfc:`2205#section-3.1.1`).
RSVP_VERSION = 1
#: Octets of the common header (:rfc:`2205#section-3.1.1`).
RSVP_HEADER_LENGTH = 8
#: Octets of an object header, the Length, Class-Num and C-Type (:rfc:`2205#section-3.1.2`).
RSVP_OBJECT_HEADER_LENGTH = 4
#: The lowest of the SESSION_ATTRIBUTE priorities, ``0`` the highest (:rfc:`3209#section-4.7.1`).
RSVP_MAX_PRIORITY = 7
#: Message format version of the Integrated Services contents of an object of C-Type 2
#: (:rfc:`2210`, appendix 1).
RSVP_INTSERV_VERSION = 0

#: Type of an EXPLICIT_ROUTE subobject holding an Autonomous System number (:rfc:`3209#section-4.3.3.4`).
_AS_SUBOBJECT = 32
#: Octets of each EXPLICIT_ROUTE subobject RFC 3209 gives a format, keyed by Type, an IPv4 and an
#: IPv6 prefix and an Autonomous System number (:rfc:`3209#section-4.3.3`).
_EXPLICIT_SIZES = {1: 8, 2: 20, _AS_SUBOBJECT: 4}  # type: dict[int, int]
#: Octets of each RECORD_ROUTE subobject RFC 3209 gives a format, keyed by Type, an IPv4 and an IPv6
#: address and the Label's header (:rfc:`3209#section-4.4.1`).
_RECORD_SIZES = {1: 8, 2: 20, 3: 4}  # type: dict[int, int]

#: Octets past each field Wireshark 5.0.1's ``dissect_rsvp_ro_subobjects`` reads of an EXPLICIT_ROUTE
#: subobject, keyed by Type, in the order it reads them; of another Type, the third octet only.
_EXPLICIT_READS = {1: (3, 6, 7), 2: (3, 18, 19), 3: (3, 8), 4: (3, 8, 12), _AS_SUBOBJECT: (3, 4), 64: (3, 4, 8),
                   65: (3, 4, 20)}  # type: dict[int, tuple[int, ...]]
#: Octets past each field Wireshark 5.0.1's ``dissect_rsvp_ro_subobjects`` reads of a RECORD_ROUTE
#: subobject, keyed by Type, in the order it reads them; of another Type, the third octet only.
_RECORD_READS = {1: (3, 6, 7, 8), 2: (3, 18, 19, 20), 3: (3, 8), 4: (3, 8, 12)}  # type: dict[int, tuple[int, ...]]

#: The Error Codes whose Error Value is the ss, u and r bits and a 12-bit sub-code, to
#: whether the u and r bits are defined: ``ssur`` for codes 1 and 12, whose sub-codes are
#: listed where ssur is 0000, and ``ss00`` for code 21, whose are listed where ss is 00
#: (:rfc:`2205#appendix-B`).
_SUB_CODED = {
    Enum_ErrorCode.Admission_Control_Failure: True,
    Enum_ErrorCode.Service_preempted: True,
    Enum_ErrorCode.Traffic_Control_Error: False,
}  # type: dict[int, bool]

#: Number of the Guaranteed service's RSpec parameter, which the service defines (:rfc:`2212`).
_GUARANTEED_RSPEC = 130
#: Numbers of the Guaranteed service's composed C and D terms, Ctot, Dtot, Csum and Dsum, in the order
#: an ADSPEC's fragment of the service carries them (:rfc:`2212`, :rfc:`2210#section-3.3.3`).
_GUARANTEED_TERMS = (133, 134, 135, 136)
#: Numbers of the general characterization parameters the default fragment of an ADSPEC carries, the
#: composed IS hop count, path bandwidth, minimum path latency and path MTU (:rfc:`2210#section-3.3.2`).
_ADSPEC_GENERAL = (Enum_IntServParameter.NUMBER_OF_IS_HOPS_composed,
                   Enum_IntServParameter.AVAILABLE_PATH_BANDWIDTH_composed,
                   Enum_IntServParameter.MINIMUM_PATH_LATENCY_composed, Enum_IntServParameter.PATH_MTU_composed)
#: 32-bit words of the data of each Integrated Services parameter :mod:`pcapkit` gives a format, keyed
#: by number: the TOKEN_BUCKET_TSPEC (:rfc:`2215#section-3`), the Guaranteed service's RSpec
#: (:rfc:`2212`), and an ADSPEC's general characterization parameters and composed C and D terms
#: (:rfc:`2210#section-3.3`).
_INTSERV_WORDS = {
    127: 5, _GUARANTEED_RSPEC: 2, **dict.fromkeys(_ADSPEC_GENERAL + _GUARANTEED_TERMS, 1),
}  # type: dict[int, int]
#: Octets past each field Wireshark 5.0.1 reads of an Integrated Services parameter past its header,
#: keyed by Class-Num, for ``dissect_rsvp_tspec``, ``dissect_rsvp_flowspec`` and
#: ``dissect_rsvp_adspec``, then by number; of another number, none, which it flags.
_INTSERV_READS = {
    Enum_ClassNum.SENDER_TSPEC: {126: (8, 12), 127: (8, 12, 16, 20, 24), 128: (8,)},
    Enum_ClassNum.FLOWSPEC: {127: (8, 12, 16, 20, 24), 128: (8,), _GUARANTEED_RSPEC: (8, 12)},
    Enum_ClassNum.ADSPEC: dict.fromkeys(_ADSPEC_GENERAL + _GUARANTEED_TERMS, (8,)),
}  # type: dict[int, dict[int, tuple[int, ...]]]
#: The parameters a fragment of each service carries, keyed by Class-Num, then by service number, for
#: a SENDER_TSPEC, whose global fragment holds a TOKEN_BUCKET_TSPEC (RFC 2210 section 3.1); a
#: FLOWSPEC, whose Controlled-Load and Guaranteed fragments hold one and, for the second, the RSpec
#: (RFC 2210 sections 3.2.1 and 3.2.2); and an ADSPEC, whose default fragment holds the general
#: characterization parameters and Guaranteed one, unless empty, the composed C and D terms (RFC 2210
#: sections 3.3.2 and 3.3.3).
_INTSERV_NEEDS = {
    Enum_ClassNum.SENDER_TSPEC: {1: (127,)},
    Enum_ClassNum.FLOWSPEC: {2: (127, _GUARANTEED_RSPEC), 5: (127,)},
    Enum_ClassNum.ADSPEC: {1: _ADSPEC_GENERAL, 2: _GUARANTEED_TERMS},
}  # type: dict[int, dict[int, tuple[int, ...]]]
