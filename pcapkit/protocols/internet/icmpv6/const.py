# -*- coding: utf-8 -*-
"""constants for ICMPv6 protocol

.. versionadded:: 1.9.0

"""

from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType as Enum_FMIPv6MessageType
from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.const.icmpv6.type import Type as Enum_Type

__all__ = ['PREF64_PREFIX_LENGTH', 'MLDV2_QUERY_SOURCES_OFFSET', 'MLD_FIXED_LENGTH', 'IND_REQUIRED_OPTIONS',
           'ND_MESSAGE_TYPES', 'ND_OPTIONS_OFFSET', 'MIPV6_FIXED_LENGTH', 'SEND_OPTIONS_OFFSET',
           'FMIPV6_OPTIONS_OFFSET', 'MPL_SEED_ID_LENGTH']

#: NAT64 prefix length, in bits, by the PREF64 option's Prefix Length Code
#: (:rfc:`8781#section-4`).
PREF64_PREFIX_LENGTH = {
    0: 96,
    1: 64,
    2: 56,
    3: 48,
    4: 40,
    5: 32,
}

#: Octets of an MLDv2 Query ahead of its Source Addresses, the ICMPv6 header's
#: included (:rfc:`9777#section-5.1`).
MLDV2_QUERY_SOURCES_OFFSET = 28

#: Octets of each MLD message ahead of what its length decides, the ICMPv6
#: header's included, by its type: the 24 of an MLDv1 Query, Report or Done
#: (:rfc:`2710#section-3`), which a Query of 28 or more extends into MLDv2's
#: (:rfc:`9777#section-8.1`), and the 8 ahead of an MLDv2 Report's records
#: (:rfc:`9777#section-5.2`).
#:
#: .. versionadded:: 1.10.0
MLD_FIXED_LENGTH = {
    Enum_Type.Multicast_Listener_Query: 24,
    Enum_Type.Multicast_Listener_Report: 24,
    Enum_Type.Multicast_Listener_Done: 24,
    Enum_Type.Version_2_Multicast_Listener_Report: 8,
}

#: Options an Inverse Neighbor Discovery message must carry, by its type
#: (:rfc:`3122#section-4.3.1`, :rfc:`3122#section-4.3.2`).
IND_REQUIRED_OPTIONS = {
    Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message: (
        Enum_NDOption.Source_Link_layer_Address,
        Enum_NDOption.Target_Link_layer_Address,
    ),
    Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message: (
        Enum_NDOption.Source_Link_layer_Address,
        Enum_NDOption.Target_Link_layer_Address,
        Enum_NDOption.Target_Address_List,
    ),
}

#: The Neighbor Discovery messages, which close with an option list
#: (:rfc:`4861#section-4`, :rfc:`3122#section-2`).
#:
#: .. versionadded:: 1.10.0
ND_MESSAGE_TYPES = frozenset({
    Enum_Type.Router_Solicitation, Enum_Type.Router_Advertisement, Enum_Type.Neighbor_Solicitation,
    Enum_Type.Neighbor_Advertisement, Enum_Type.Redirect_Message,
    Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message,
    Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message,
})

#: Octets of each Neighbor Discovery message ahead of its options, the ICMPv6
#: header's included, by its type (:rfc:`4861#section-4.1`,
#: :rfc:`4861#section-4.2`, :rfc:`4861#section-4.3`, :rfc:`4861#section-4.4`,
#: :rfc:`4861#section-4.5`, :rfc:`3122#section-2.1`, :rfc:`3122#section-2.2`).
#:
#: .. versionadded:: 1.10.0
ND_OPTIONS_OFFSET = {
    Enum_Type.Router_Solicitation: 8,
    Enum_Type.Router_Advertisement: 16,
    Enum_Type.Neighbor_Solicitation: 24,
    Enum_Type.Neighbor_Advertisement: 24,
    Enum_Type.Redirect_Message: 40,
    Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message: 8,
    Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message: 8,
}

#: Octets of each Mobile IPv6 message ahead of what its length decides, the
#: ICMPv6 header's included, by its type (:rfc:`6275#section-6.5`,
#: :rfc:`6275#section-6.6`, :rfc:`6275#section-6.7`, :rfc:`6275#section-6.8`).
#:
#: .. versionadded:: 1.13.0
MIPV6_FIXED_LENGTH = {
    Enum_Type.Home_Agent_Address_Discovery_Request_Message: 8,
    Enum_Type.Home_Agent_Address_Discovery_Reply_Message: 8,
    Enum_Type.Mobile_Prefix_Solicitation: 8,
    Enum_Type.Mobile_Prefix_Advertisement: 8,
}

#: Octets of each SEND Certification Path message ahead of its options, the
#: ICMPv6 header's included, by its type (:rfc:`3971#section-6.4.1`,
#: :rfc:`3971#section-6.4.2`).
#:
#: .. versionadded:: 1.13.0
SEND_OPTIONS_OFFSET = {
    Enum_Type.Certification_Path_Solicitation_Message: 8,
    Enum_Type.Certification_Path_Advertisement_Message: 12,
}

#: Octets of each FMIPv6 message ahead of its options, the ICMPv6 header's
#: included, by its Subtype, for those whose ICMPv6 message holds a Reserved
#: octet, an Identifier and options past the Subtype
#: (:rfc:`5568#section-6.1.1`, :rfc:`5568#section-6.1.2`).
#:
#: .. versionadded:: 1.13.0
FMIPV6_OPTIONS_OFFSET = {
    Enum_FMIPv6MessageType.RtSolPr: 8,
    Enum_FMIPv6MessageType.PrRtAdv: 8,
}

#: Octets of an MPL Seed Info's seed-id, by its S field (:rfc:`7731#section-6.3`).
#:
#: .. versionadded:: 1.13.0
MPL_SEED_ID_LENGTH = (0, 2, 8, 16)

#: Wireshark's ``MAX_DNAME_LEN``, the octets ``expand_dns_name``
#: (:file:`epan/dissectors/packet-dns.c`) writes a name into, its NUL included,
#: and the compression pointers it follows in one name before taking them as looping.
_WIRESHARK_MAX_DNAME_LEN = 255
