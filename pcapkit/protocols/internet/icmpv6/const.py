# -*- coding: utf-8 -*-
"""constants for ICMPv6 protocol

.. versionadded:: 1.9.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmpv6.destination_unreachable_code import \
    DestinationUnreachableCode as Enum_DestinationUnreachableCode
from pcapkit.const.icmpv6.extended_echo_reply_code import \
    ExtendedEchoReplyCode as Enum_ExtendedEchoReplyCode
from pcapkit.const.icmpv6.extended_echo_request_code import \
    ExtendedEchoRequestCode as Enum_ExtendedEchoRequestCode
from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType as Enum_FMIPv6MessageType
from pcapkit.const.icmpv6.home_agent_address_discovery_reply_code import \
    HomeAgentAddressDiscoveryReplyCode as Enum_HomeAgentAddressDiscoveryReplyCode
from pcapkit.const.icmpv6.home_agent_address_discovery_request_code import \
    HomeAgentAddressDiscoveryRequestCode as Enum_HomeAgentAddressDiscoveryRequestCode
from pcapkit.const.icmpv6.mobile_prefix_advertisement_code import \
    MobilePrefixAdvertisementCode as Enum_MobilePrefixAdvertisementCode
from pcapkit.const.icmpv6.mobile_prefix_solicitation_code import \
    MobilePrefixSolicitationCode as Enum_MobilePrefixSolicitationCode
from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.const.icmpv6.node_information_query_code import \
    NodeInformationQueryCode as Enum_NodeInformationQueryCode
from pcapkit.const.icmpv6.node_information_response_code import \
    NodeInformationResponseCode as Enum_NodeInformationResponseCode
from pcapkit.const.icmpv6.parameter_problem_code import \
    ParameterProblemCode as Enum_ParameterProblemCode
from pcapkit.const.icmpv6.qtype import Qtype as Enum_Qtype
from pcapkit.const.icmpv6.router_renumbering_code import \
    RouterRenumberingCode as Enum_RouterRenumberingCode
from pcapkit.const.icmpv6.time_exceeded_code import TimeExceededCode as Enum_TimeExceededCode
from pcapkit.const.icmpv6.type import Type as Enum_Type
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from pcapkit.corekit.enum import EnumLookup

__all__ = ['PREF64_PREFIX_LENGTH', 'MLDV2_QUERY_SOURCES_OFFSET', 'MLD_FIXED_LENGTH', 'IND_REQUIRED_OPTIONS',
           'ND_MESSAGE_TYPES', 'ND_OPTIONS_OFFSET', 'NI_FLAGS', 'MIPV6_FIXED_LENGTH', 'SEND_OPTIONS_OFFSET',
           'FMIPV6_OPTIONS_OFFSET', 'DUPLICATE_ADDRESS_ROVR_LENGTH', 'DUPLICATE_ADDRESS_OPTIONS_OFFSET',
           'MPL_SEED_ID_LENGTH', 'RESERVED_BITS', 'RESERVED_WHERE', 'SPARE_BITS', 'RESERVED_MIMIC',
           'TRUST_ANCHOR_SKI_HASHES', 'TRUST_ANCHOR_EXPERIMENTAL', 'CODE_REGISTRIES']

#: IANA's Code registry of each type, which its ``code`` is read and made as a
#: member of.
#:
#: .. versionadded:: 1.13.0
CODE_REGISTRIES = {
    Enum_Type.Destination_Unreachable: Enum_DestinationUnreachableCode,
    Enum_Type.Time_Exceeded: Enum_TimeExceededCode,
    Enum_Type.Parameter_Problem: Enum_ParameterProblemCode,
    Enum_Type.Router_Renumbering: Enum_RouterRenumberingCode,
    Enum_Type.ICMP_Node_Information_Query: Enum_NodeInformationQueryCode,
    Enum_Type.ICMP_Node_Information_Response: Enum_NodeInformationResponseCode,
    Enum_Type.Home_Agent_Address_Discovery_Request_Message: Enum_HomeAgentAddressDiscoveryRequestCode,
    Enum_Type.Home_Agent_Address_Discovery_Reply_Message: Enum_HomeAgentAddressDiscoveryReplyCode,
    Enum_Type.Mobile_Prefix_Solicitation: Enum_MobilePrefixSolicitationCode,
    Enum_Type.Mobile_Prefix_Advertisement: Enum_MobilePrefixAdvertisementCode,
    Enum_Type.Extended_Echo_Request: Enum_ExtendedEchoRequestCode,
    Enum_Type.Extended_Echo_Reply: Enum_ExtendedEchoReplyCode,
}  # type: dict[int, type[EnumLookup]]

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

#: Flags of a Node Information message each Qtype defines, by its data models'
#: name and bit (:rfc:`4620#section-6.3`, :rfc:`4620#section-6.4`); a Query
#: defines no T flag.
#:
#: .. versionadded:: 1.13.0
NI_FLAGS = {
    Enum_Qtype.Node_Addresses: {'g_flag': 0x20, 's_flag': 0x10, 'l_flag': 0x08, 'c_flag': 0x04, 'a_flag': 0x02,
                                't_flag': 0x01},
    Enum_Qtype.IPv4_Addresses: {'a_flag': 0x02, 't_flag': 0x01},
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
#: included, by the Subtypes laid out as an ICMPv6 message
#: (:rfc:`5568#section-6.1.1`, :rfc:`5568#section-6.1.2`), the HI and HAck
#: those of :rfc:`5268#section-6.2.1` and :rfc:`5268#section-6.2.2`.
#:
#: .. versionadded:: 1.13.0
FMIPV6_OPTIONS_OFFSET = {
    Enum_FMIPv6MessageType.RtSolPr: 8,
    Enum_FMIPv6MessageType.PrRtAdv: 8,
    Enum_FMIPv6MessageType.HI_Deprecated: 8,
    Enum_FMIPv6MessageType.HAck_Deprecated: 8,
}

#: Octets of a Duplicate Address Request or Confirmation's ROVR, by its Code
#: Suffix: the EUI-64 of Code Suffix 0 (:rfc:`6775#section-4.4`), and the sizes
#: :rfc:`8505#section-4.2` gives; a Code Suffix it leaves out sizes none.
#:
#: .. versionadded:: 1.13.0
DUPLICATE_ADDRESS_ROVR_LENGTH = {0: 8, 1: 8, 2: 16, 3: 24, 4: 32}

#: Octets of a Duplicate Address Request or Confirmation ahead of its options,
#: the ICMPv6 header's included, by its Code Suffix: its ROVR's, and the 24 of
#: the other fields (:rfc:`6775#section-4.4`, :rfc:`8505#section-4.2`).
#:
#: .. versionadded:: 1.13.0
DUPLICATE_ADDRESS_OPTIONS_OFFSET = {suffix: 24 + rovr for suffix, rovr in DUPLICATE_ADDRESS_ROVR_LENGTH.items()}

#: Octets of an MPL Seed Info's seed-id, by its S field (:rfc:`7731#section-6.3`).
#:
#: .. versionadded:: 1.13.0
MPL_SEED_ID_LENGTH = (0, 2, 8, 16)

#: Reserved bits a sender zeroes, by the data model of the message, option or
#: entry holding them and its field: a mask of them, :data:`None` where the
#: whole field is reserved, :obj:`bytes` masking its leading octets, or the
#: field holding a prefix's length, past which the prefix's bits are reserved.
#: Of a flags field, they are the bits its IANA registry leaves unassigned:
#: those of the Router Advertisement flags (:rfc:`5175#section-5`) and of the
#: Prefix Information Option flags (:rfc:`8425#section-4`), and all but the R
#: flag of :rfc:`3963#section-7`. :data:`RESERVED_WHERE` limits some.
#:
#: .. versionadded:: 1.13.0
RESERVED_BITS = {
    # RFC 4443 sections 3.1 and 3.3, past the Length of RFC 4884 section 4.5.
    'DestinationUnreachable': {'unused': None},
    'TimeExceeded': {'unused': None},
    # RFC 2710 section 3.5, RFC 9777 sections 5.1.4 and 5.2.1, a Report's being its Code octet.
    'MLDv1': {'reserved': None},
    'MLDv2Query': {'reserved': None},
    'MLDv2Report': {'code': None},
    # RFC 4861 sections 4.1 to 4.5.
    'RouterSolicitation': {'reserved': None},
    'RouterAdvertisement': {'reserved': None},
    'NeighborSolicitation': {'reserved': None},
    'NeighborAdvertisement': {'reserved': None},
    'Redirect': {'reserved': None},
    # RFC 2894 section 3.
    'RouterRenumbering': {'res': None, 'reserved': None},
    'PrefixControlOperation': {'reserved': None},
    'UsePrefixPart': {'reserved': None},
    'MatchReport': {'reserved': None},
    # RFC 4620 section 4, the flags the Qtype defines none for.
    'NodeInformationQuery': {'unused': None},
    'NodeInformationResponse': {'unused': None},
    # RFC 3122 sections 2.1 and 2.2.
    'InverseNeighborDiscovery': {'reserved': None},
    # RFC 6275 sections 6.5 to 6.8.
    'HomeAgentAddressDiscoveryRequest': {'reserved': None},
    'HomeAgentAddressDiscoveryReply': {'reserved': None},
    'MobilePrefixSolicitation': {'reserved': None},
    'MobilePrefixAdvertisement': {'reserved': None},
    # RFC 3971 section 6.4.2; the Solicitation of section 6.4.1 has no Reserved.
    'CertificationPathAdvertisement': {'reserved': None},
    # RFC 4065 section 8, RFC 4066 section 5.1.1 and RFC 4067 section 3.2.
    'ExperimentalMobility': {'reserved': None},
    # RFC 4068 sections 6.1.1 to 6.2.2.
    'FMIPv6Message': {'reserved': None},
    # RFC 4286 sections 4.1.2 and 5.1.2, the Code octet.
    'MulticastRouterDiscovery': {'code': None},
    # RFC 5568 sections 6.1.1 and 6.1.2, and RFC 5268 sections 6.2.1 and 6.2.2.
    'FMIPv6': {'reserved': None},
    # RFC 6743 section 2.
    'ILNPv6LocatorUpdate': {'reserved': None},
    # The Code Prefix (RFC 8505 section 4.2), the Status bits of RFC 9010 section 8 by inference or those after
    # the P-Field (RFC 9685 section 7.2), the TID (RFC 6775 section 4.4), and the r bit and padding of a Prefix
    # (RFC 9926 section 7.3).
    'DuplicateAddressRequest': {'code': 0xF0, 'reserved': None, 'tid': None, 'prefix_reserved': None,
                                'prefix': 'prefix_length'},
    'DuplicateAddressConfirmation': {'code': 0xF0, 'reserved': None, 'tid': None},
    # RFC 8335 sections 2 and 3.
    'ExtendedEchoRequest': {'reserved': None},
    'ExtendedEchoReply': {'reserved': None},
    # RFC 4861 sections 4.6.2 to 4.6.4.
    'PrefixInformationOption': {'reserved1': None, 'reserved2': None, 'prefix': 'prefix_length'},
    'RedirectedHeaderOption': {'reserved': None},
    'MTUOption': {'reserved': None},
    # RFC 6275 sections 7.3 and 7.4, the R flag of RFC 3963 section 7.3 aside.
    'AdvertisementIntervalOption': {'reserved': None},
    'HomeAgentInformationOption': {'reserved': 0x7FFF},
    # RFC 3122 section 3.
    'AddressListOption': {'reserved': None},
    # RFC 3971 sections 5.1, 5.2, 5.3.1, 6.4.3 and 6.4.4, and RFC 6496 section 5.1.
    'CGAOption': {'reserved': None, 'padding': None},
    'SignatureOption': {'reserved': None},
    'TimestampOption': {'reserved': None},
    'TrustAnchorOption': {'padding': None},
    'CertificateOption': {'reserved': None},
    # RFC 4191 section 2.3.
    'RouteInformationOption': {'reserved1': None, 'reserved2': None, 'prefix': 'prefix_length'},
    # RFC 5175 section 4, bits 8 to 53, ahead of the two for private experimentation.
    'RAFlagsExtensionOption': {'bits': b'\xff\xff\xff\xff\xff\xfc'},
    # RFC 6775 section 4.1, RFC 8505 section 4.1, RFC 9010 section 8 and RFC 9926 section 7.2.
    'AddressRegistrationOption': {'reserved1': None, 'reserved2': None, 'tid': None},
    # RFC 6775 section 4.2, the Context Prefix's padding past the Context Length among them.
    'SixLoWPANContextOption': {'reserved1': None, 'reserved2': None, 'prefix': 'context_length'},
    # RFC 8928 sections 4.3 and 4.4.
    'CryptoIDParametersOption': {'reserved1': None, 'padding': None},
    'NDPSignatureOption': {'reserved1': None, 'reserved2': None, 'padding': None},
}

#: Fields of :data:`RESERVED_BITS` reserved only where another field of their
#: data model holds one of the values given, as that field's name and the
#: values, by data model and field: the Reserved of a CARD or CXTP message, as
#: another Experimental Mobility protocol may define it (:rfc:`4065#section-8`);
#: the TID of a Duplicate Address message of Code Suffix 0, the Reserved octet
#: of :rfc:`6775#section-4.4` there (:rfc:`8505#section-4.2`); a Prefix's
#: padding past a Prefix Length of 16 to 120 (:rfc:`9926#section-7.3`), the
#: Prefix Length one the data ends before reading as zero; and an Address
#: Registration option's TID where its T flag is unset, the Reserved octet of
#: :rfc:`6775#section-4.1` there (:rfc:`8505#section-4.1`).
#:
#: .. versionadded:: 1.13.0
RESERVED_WHERE = {
    'ExperimentalMobility': {
        'reserved': ('subtype', (Enum_MobilitySubtype.CARD, Enum_MobilitySubtype.CXTP)),
    },
    'DuplicateAddressRequest': {
        'tid': ('code_suffix', (0,)),
        'prefix': ('prefix_length', range(16, 121)),
    },
    'DuplicateAddressConfirmation': {
        'tid': ('code_suffix', (0,)),
    },
    'AddressRegistrationOption': {
        'tid': ('t_flag', (False,)),
    },
}

#: Hash whose digest a Trust Anchor option's Name holds as a Subject Key
#: Identifier, by Name Type (:rfc:`6495`), as :func:`hashlib.new` names it.
#:
#: .. versionadded:: 1.13.0
TRUST_ANCHOR_SKI_HASHES = {3: 'sha1', 4: 'sha224', 5: 'sha256', 6: 'sha384', 7: 'sha512'}

#: Name Types of a Trust Anchor option reserved for experimental use (:rfc:`6495`).
#:
#: .. versionadded:: 1.13.0
TRUST_ANCHOR_EXPERIMENTAL = frozenset({253, 254})

#: Reserved or unassigned bits no RFC has a sender zero, by data model and
#: field as in :data:`RESERVED_BITS`: the Reserved of an RDNSS or DNSSL option
#: (:rfc:`8106#section-5`), and of an MLDv2 message's Flags those the IANA
#: registries of :rfc:`9778#section-2.2` and :rfc:`9778#section-2.3` leave
#: unassigned, all but the E flag (:rfc:`9777#section-5.1.6`,
#: :rfc:`9777#section-5.2.3`).
#:
#: .. versionadded:: 1.13.0
SPARE_BITS = {
    'MLDv2Query': {'flags': 0b0111},
    'MLDv2Report': {'flags': 0x7FFF},
    'RDNSSOption': {'reserved': None},
    'DNSSLOption': {'reserved': None},
}

#: Each engine's verdict on a bit of :data:`RESERVED_BITS` or
#: :data:`SPARE_BITS` set, at the site ``'reserved'``, for the name of the data
#: model holding it, as :func:`~pcapkit.utilities.conformance.engine_verdict`
#: reads it: Wireshark reads the field silently in all but the Crypto-ID
#: Parameters and NDP Signature options, which ``dissect_icmpv6_nd_opt`` leaves
#: undecoded (:file:`dissectors/packet-icmpv6.c`), dpkt in the errors
#: ``ICMP6.Error`` reads (:file:`dpkt/icmp6.py`), and Scapy 2.8.0 in all but the
#: messages it reads none of and the CGA, RSA Signature, Timestamp, Trust Anchor,
#: Certificate, Proxy Signature, Address Registration, 6LoWPAN Context,
#: Crypto-ID Parameters and NDP Signature options, which it reads as
#: ``ICMPv6NDOptUnknown`` (:file:`scapy/layers/inet6.py`).
#:
#: .. versionadded:: 1.13.0
RESERVED_MIMIC = RuleSet(
    Rule('reserved', 'wireshark', 'accept',
         when=lambda name: name not in {'CryptoIDParametersOption', 'NDPSignatureOption'}),
    Rule('reserved', 'dpkt', 'accept', when=lambda name: name in {'DestinationUnreachable', 'TimeExceeded'}),
    Rule('reserved', 'scapy', 'accept', when=lambda name: name not in {
        'RouterRenumbering', 'PrefixControlOperation', 'UsePrefixPart', 'MatchReport',
        'CertificationPathAdvertisement', 'ExperimentalMobility', 'FMIPv6Message', 'FMIPv6', 'ILNPv6LocatorUpdate',
        'DuplicateAddressRequest', 'DuplicateAddressConfirmation', 'ExtendedEchoRequest', 'ExtendedEchoReply',
        'CGAOption', 'SignatureOption', 'TimestampOption', 'TrustAnchorOption', 'CertificateOption',
        'AddressRegistrationOption', 'SixLoWPANContextOption', 'CryptoIDParametersOption', 'NDPSignatureOption',
    }),
)

#: Wireshark's ``MAX_DNAME_LEN``, the octets ``expand_dns_name``
#: (:file:`epan/dissectors/packet-dns.c`) writes a name into, its NUL included,
#: and the compression pointers it follows in one name before taking them as looping.
_WIRESHARK_MAX_DNAME_LEN = 255
