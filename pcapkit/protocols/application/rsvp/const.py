# -*- coding: utf-8 -*-
"""constants for RSVP protocol

.. versionadded:: 1.13.0

"""

from pcapkit.const.rsvp.error_code import ErrorCode as Enum_ErrorCode

__all__ = ['RSVP_VERSION', 'RSVP_HEADER_LENGTH', 'RSVP_OBJECT_HEADER_LENGTH']

#: Version of RSVP the common header carries (:rfc:`2205#section-3.1.1`).
RSVP_VERSION = 1
#: Octets of the common header (:rfc:`2205#section-3.1.1`).
RSVP_HEADER_LENGTH = 8
#: Octets of an object header, the Length, Class-Num and C-Type (:rfc:`2205#section-3.1.2`).
RSVP_OBJECT_HEADER_LENGTH = 4

#: The Error Codes whose Error Value is the ss, u and r bits and a 12-bit sub-code, to
#: whether the u and r bits are defined: ``ssur`` for codes 1 and 12, whose sub-codes are
#: listed where ssur is 0000, and ``ss00`` for code 21, whose are listed where ss is 00
#: (:rfc:`2205#appendix-B`).
_SUB_CODED = {
    Enum_ErrorCode.Admission_Control_Failure: True,
    Enum_ErrorCode.Service_preempted: True,
    Enum_ErrorCode.Traffic_Control_Error: False,
}  # type: dict[int, bool]
