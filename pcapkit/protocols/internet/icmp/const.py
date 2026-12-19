# -*- coding: utf-8 -*-
"""constants for ICMP family

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.icmp.fmipv4_address_code import FMIPv4AddressCode as Enum_FMIPv4AddressCode
from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as Enum_FMIPv4OptionType
from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmp.type import Type as Enum_ICMPv4Type
from pcapkit.const.icmpv6.destination_unreachable_code import \
    DestinationUnreachableCode as Enum_DestinationUnreachableCode
from pcapkit.const.icmpv6.type import Type as Enum_ICMPv6Type
from pcapkit.const.mh.lla_code import LLACode as Enum_LLACode

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['MPLS_LABEL_STACK_MESSAGES', 'INTERFACE_INFORMATION_MESSAGES', 'INTERFACE_IDENTIFICATION_MESSAGES',
           'EXTENDED_INFORMATION_MESSAGES', 'REFLECT_ALL_MESSAGES', 'FMIPV4_MESSAGES', 'FMIPV4_CODES',
           'FMIPV4_REQUIRED_OPTIONS', 'FMIPV4_RESERVED_BITS', 'FMIPV6_MESSAGES', 'FMIPV6_CODES']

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

#: Options each FMIPv4 message must carry (:rfc:`4988#section-5.3` to
#: :rfc:`4988#section-5.5`), by subtype: each as the ICMP codes it binds, or
#: :data:`None` for all, the option type, the Option-Codes that meet it, and the
#: option's name in a warning.
FMIPV4_REQUIRED_OPTIONS = {
    Enum_MobilitySubtype.RtSolPr_for_IPv4: (
        (None, Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format,
         frozenset({Enum_LLACode.Wildcard, Enum_LLACode.New_Access_Point}), 'New Access Point Link-layer Address'),
    ),
    Enum_MobilitySubtype.PrRtAdv_for_IPv4: (
        # Each Option-Code that names an access point (RFC 4988 section 6.1).
        (None, Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format,
         frozenset({Enum_LLACode.New_Access_Point, Enum_LLACode.access_point, Enum_LLACode.no_prefix_information,
                    Enum_LLACode.no_fast_handover_support}), 'New Access Point Link-layer Address'),
        (frozenset({0, 1}), Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format,
         frozenset({Enum_LLACode.NAR}), "New Router's Link-layer Address"),
        (frozenset({0, 1}), Enum_FMIPv4OptionType.New_IPv4_Address,
         frozenset({Enum_FMIPv4AddressCode.NAR_IP_Address}), "New Router's IP Address"),
    ),
    Enum_MobilitySubtype.HI_for_IPv4: (
        (None, Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format,
         frozenset({Enum_LLACode.MN}), 'Link-layer address of MN'),
        (None, Enum_FMIPv4OptionType.New_IPv4_Address,
         frozenset({Enum_FMIPv4AddressCode.Previous_CoA}), 'Previous Care-of Address'),
    ),
}  # type: dict[int, tuple[tuple[Optional[frozenset[int]], int, frozenset[int], str], ...]]

#: Bits of the octet after the subtype that each FMIPv4 message reserves, which its
#: checksum takes as 0 (:rfc:`4988#section-5.3` to :rfc:`4988#section-5.6`): the
#: whole octet, but an HI's S and U flags.
FMIPV4_RESERVED_BITS = {
    Enum_MobilitySubtype.RtSolPr_for_IPv4: 0xFF,
    Enum_MobilitySubtype.PrRtAdv_for_IPv4: 0xFF,
    Enum_MobilitySubtype.HI_for_IPv4: 0x3F,
    Enum_MobilitySubtype.HAck_for_IPv4: 0xFF,
}  # type: dict[int, int]

#: Messages, as ``(alias, type)``, that carry the FMIPv6 subtypes of
#: :data:`FMIPV6_CODES` (:rfc:`4068#section-6`).
FMIPV6_MESSAGES = frozenset({
    ('ICMPv6', Enum_ICMPv6Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby),
})

#: Subtypes of the FMIPv6 messages (:rfc:`4068#section-6`), whose bodies lay
#: out the reserved octets.
FMIPV6_CODES = frozenset({
    Enum_MobilitySubtype.RtSolPr, Enum_MobilitySubtype.PrRtAdv, Enum_MobilitySubtype.HI, Enum_MobilitySubtype.HAck,
})

#: Messages, as ``(alias, type)``, whose extension structure Scapy 2.8.0 reads
#: (``ICMP`` in :file:`scapy/layers/inet.py`, ``ICMPv6DestUnreach`` and
#: ``ICMPv6TimeExceeded`` in :file:`scapy/layers/inet6.py`).
_SCAPY_EXTENSIONS = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv4', Enum_ICMPv4Type.Parameter_Problem),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})
