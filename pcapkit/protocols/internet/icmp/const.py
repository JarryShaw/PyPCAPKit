# -*- coding: utf-8 -*-
"""constants for ICMP family

.. versionadded:: 1.13.0

"""

from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmp.type import Type as Enum_ICMPv4Type
from pcapkit.const.icmpv6.destination_unreachable_code import \
    DestinationUnreachableCode as Enum_DestinationUnreachableCode
from pcapkit.const.icmpv6.type import Type as Enum_ICMPv6Type

__all__ = ['MPLS_LABEL_STACK_MESSAGES', 'INTERFACE_INFORMATION_MESSAGES', 'INTERFACE_IDENTIFICATION_MESSAGES',
           'EXTENDED_INFORMATION_MESSAGES', 'REFLECT_ALL_MESSAGES', 'FMIPV4_MESSAGES', 'FMIPV4_CODES']

#: Messages, as ``(alias, type)``, that the MPLS Label Stack Object is appended to
#: (:rfc:`4950#section-5`).
MPLS_LABEL_STACK_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})

#: Messages, as ``(alias, type)``, that the Interface Information, Node Identification
#: and Extended Interface Information Objects are appended to (:rfc:`5837#section-4`).
INTERFACE_INFORMATION_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv4', Enum_ICMPv4Type.Parameter_Problem),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})

#: Messages, as ``(alias, type)``, that the Interface Identification Object is
#: appended to (:rfc:`8335#section-2`).
INTERFACE_IDENTIFICATION_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Extended_Echo_Request), ('ICMPv6', Enum_ICMPv6Type.Extended_Echo_Request),
})

#: Messages, as ``(alias, type, code)``, that the Extended Information Object is
#: appended to: the ICMPv6 Destination Unreachable error of Code 8, Headers too long,
#: the one message format :rfc:`8883#section-3.1` lays it out in.
EXTENDED_INFORMATION_MESSAGES = frozenset({
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable, Enum_DestinationUnreachableCode.Headers_too_long),
})

#: Messages, as ``(alias, type)``, that the Reflect All Object is appended to
#: (draft-ietf-6man-icmpv6-reflection-19 section 4).
REFLECT_ALL_MESSAGES = frozenset({
    ('ICMPv6', Enum_ICMPv6Type.Extended_Echo_Request), ('ICMPv6', Enum_ICMPv6Type.Extended_Echo_Reply),
})

#: Messages, as ``(alias, type)``, that carry the FMIPv4 subtypes of
#: :data:`FMIPV4_CODES` (:rfc:`4988#section-8`).
FMIPV4_MESSAGES = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby),
})

#: ICMP codes each FMIPv4 message defines (:rfc:`4988#section-5`), as the codes
#: and how a warning names them.
FMIPV4_CODES = {
    Enum_MobilitySubtype.RtSolPr_for_IPv4: (frozenset({0}), '0'),
    Enum_MobilitySubtype.PrRtAdv_for_IPv4: (frozenset(range(5)), '0 to 4'),
    Enum_MobilitySubtype.HI_for_IPv4: (frozenset({0, 1}), '0 or 1'),
    Enum_MobilitySubtype.HAck_for_IPv4: (frozenset({*range(5), 128, 129, 130}), '0 to 4 or 128 to 130'),
}  # type: dict[int, tuple[frozenset[int], str]]

#: Messages, as ``(alias, type)``, whose extension structure Scapy 2.8.0 reads
#: (``ICMP`` in :file:`scapy/layers/inet.py`, ``ICMPv6DestUnreach`` and
#: ``ICMPv6TimeExceeded`` in :file:`scapy/layers/inet6.py`).
_SCAPY_EXTENSIONS = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv4', Enum_ICMPv4Type.Parameter_Problem),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})
