# -*- coding: utf-8 -*-
"""constants for ICMPv4 protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.icmp.address_mask_reply_code import \
    AddressMaskReplyCode as Enum_AddressMaskReplyCode
from pcapkit.const.icmp.address_mask_request_code import \
    AddressMaskRequestCode as Enum_AddressMaskRequestCode
from pcapkit.const.icmp.alternate_host_address_code import \
    AlternateHostAddressCode as Enum_AlternateHostAddressCode
from pcapkit.const.icmp.destination_unreachable_code import \
    DestinationUnreachableCode as Enum_DestinationUnreachableCode
from pcapkit.const.icmp.echo_code import EchoCode as Enum_EchoCode
from pcapkit.const.icmp.echo_reply_code import EchoReplyCode as Enum_EchoReplyCode
from pcapkit.const.icmp.extended_echo_reply_code import \
    ExtendedEchoReplyCode as Enum_ExtendedEchoReplyCode
from pcapkit.const.icmp.extended_echo_request_code import \
    ExtendedEchoRequestCode as Enum_ExtendedEchoRequestCode
from pcapkit.const.icmp.information_reply_code import \
    InformationReplyCode as Enum_InformationReplyCode
from pcapkit.const.icmp.information_request_code import \
    InformationRequestCode as Enum_InformationRequestCode
from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmp.parameter_problem_code import \
    ParameterProblemCode as Enum_ParameterProblemCode
from pcapkit.const.icmp.photuris_code import PhoturisCode as Enum_PhoturisCode
from pcapkit.const.icmp.redirect_code import RedirectCode as Enum_RedirectCode
from pcapkit.const.icmp.router_advertisement_code import \
    RouterAdvertisementCode as Enum_RouterAdvertisementCode
from pcapkit.const.icmp.router_solicitation_code import \
    RouterSolicitationCode as Enum_RouterSolicitationCode
from pcapkit.const.icmp.source_quench_code import SourceQuenchCode as Enum_SourceQuenchCode
from pcapkit.const.icmp.time_exceeded_code import TimeExceededCode as Enum_TimeExceededCode
from pcapkit.const.icmp.timestamp_code import TimestampCode as Enum_TimestampCode
from pcapkit.const.icmp.timestamp_reply_code import TimestampReplyCode as Enum_TimestampReplyCode
from pcapkit.const.icmp.type import Type as Enum_Type
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from pcapkit.corekit.enum import EnumLookup

__all__ = ['RESERVED_BITS', 'RESERVED_WHERE', 'RESERVED_MIMIC', 'CODE_REGISTRIES']

#: IANA's Code registry of each type, which its ``code`` is read and made as a
#: member of.
#:
#: .. versionadded:: 1.13.0
CODE_REGISTRIES = {
    Enum_Type.Echo_Reply: Enum_EchoReplyCode,
    Enum_Type.Destination_Unreachable: Enum_DestinationUnreachableCode,
    Enum_Type.Source_Quench: Enum_SourceQuenchCode,
    Enum_Type.Redirect: Enum_RedirectCode,
    Enum_Type.Alternate_Host_Address: Enum_AlternateHostAddressCode,
    Enum_Type.Echo: Enum_EchoCode,
    Enum_Type.Router_Advertisement: Enum_RouterAdvertisementCode,
    Enum_Type.Router_Solicitation: Enum_RouterSolicitationCode,
    Enum_Type.Time_Exceeded: Enum_TimeExceededCode,
    Enum_Type.Parameter_Problem: Enum_ParameterProblemCode,
    Enum_Type.Timestamp: Enum_TimestampCode,
    Enum_Type.Timestamp_Reply: Enum_TimestampReplyCode,
    Enum_Type.Information_Request: Enum_InformationRequestCode,
    Enum_Type.Information_Reply: Enum_InformationReplyCode,
    Enum_Type.Address_Mask_Request: Enum_AddressMaskRequestCode,
    Enum_Type.Address_Mask_Reply: Enum_AddressMaskReplyCode,
    Enum_Type.Photuris: Enum_PhoturisCode,
    Enum_Type.Extended_Echo_Request: Enum_ExtendedEchoRequestCode,
    Enum_Type.Extended_Echo_Reply: Enum_ExtendedEchoReplyCode,
}  # type: dict[int, type[EnumLookup]]

#: Reserved bits a sender zeroes, by the data model of the message or body
#: holding them and its field, each field reserved whole, as
#: :meth:`ICMP._check_reserved <pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved>`
#: takes them. :rfc:`792` has a sender zero any field it labels unused, and the
#: Traceroute and Mobile Registration messages label theirs so, with no rule of
#: their own. :data:`RESERVED_WHERE` limits some.
RESERVED_BITS = {
    # RFC 792 (Message Formats), whose unused octets past the Length RFC 4884 sections 4.1 to 4.3 keep; the
    # Next-Hop MTU of RFC 1191 section 4 takes the second at code 4.
    'DestinationUnreachable': {'unused': None, 'unused_2': None},
    'SourceQuench': {'unused': None},
    'TimeExceeded': {'unused': None, 'unused_2': None},
    'ParameterProblem': {'unused': None},
    # RFC 1256 section 3.
    'RouterSolicitation': {'reserved': None},
    # RFC 1393 section 2.3, and draft-simpson-ipv6-discov-formats-01 sections 1.3 and 1.4.
    'Traceroute': {'unused': None},
    'MobileRegistrationRequest': {'unused': None},
    'MobileRegistrationReply': {'unused': None},
    # draft-simpson-ipv6-discov-formats-02 section 1.1.
    'WhereAreYou': {'reserved': None},
    # draft-ietf-ipsec-skip-adp-00 section 1.
    'SKIP': {'reserved': None},
    # RFC 2521 section 2.
    'Photuris': {'reserved': None},
    # RFC 4065 section 8, RFC 4066 section 5.1.1 and RFC 4067 section 3.2.
    'ExperimentalMobility': {'reserved': None},
    # RFC 4988 sections 5.3 to 5.6, the bits after an HI's S and U flags.
    'RtSolPrMessage': {'reserved': None},
    'PrRtAdvMessage': {'reserved': None},
    'HIMessage': {'reserved': None},
    'HAckMessage': {'reserved': None},
    # RFC 8335 sections 2 and 3.
    'ExtendedEchoRequest': {'reserved': None},
    'ExtendedEchoReply': {'reserved': None},
}

#: Fields of :data:`RESERVED_BITS` reserved only where another field of their
#: data model holds one of the values given, as that field's name and the
#: values, by data model and field: the RESRVD of a SKIP message of version 1,
#: as another version names another layout, and the Reserved of a CARD or CXTP
#: message, as another Experimental Mobility protocol may define it
#: (:rfc:`4065#section-8`).
RESERVED_WHERE = {
    'SKIP': {
        'reserved': ('version', (1,)),
    },
    'ExperimentalMobility': {
        'reserved': ('subtype', (Enum_MobilitySubtype.CARD, Enum_MobilitySubtype.CXTP)),
    },
}

#: Each engine's verdict on a bit of :data:`RESERVED_BITS` set, at the site
#: ``'reserved'``, for the name of the data model holding it, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads it: Wireshark
#: reads the field silently in the errors and Extended Echo messages
#: ``dissect_icmp`` reads the second word of (:file:`dissectors/packet-icmp.c`),
#: dpkt in the errors ``ICMP`` reads it of (:file:`dpkt/icmp.py`), and Scapy
#: 2.8.0 in all of them, as ``ICMP`` reads it of any type
#: (:file:`scapy/layers/inet.py`).
RESERVED_MIMIC = RuleSet(
    Rule('reserved', 'wireshark', 'accept', when=lambda name: name in {
        'DestinationUnreachable', 'TimeExceeded', 'ParameterProblem', 'ExtendedEchoRequest', 'ExtendedEchoReply',
    }),
    Rule('reserved', 'dpkt', 'accept',
         when=lambda name: name in {'DestinationUnreachable', 'SourceQuench', 'TimeExceeded'}),
    Rule('reserved', 'scapy', 'accept'),
)

#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, by
#: :ref:`mimic-mode-icmpv4` (:issue:`4198`).
_MIMIC_RULES = RuleSet(
    # A Router Advertisement's code, number of addresses and address entry size, and a Router
    # Solicitation's code.
    Rule('router_advertisement_code', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('router_advertisement_addresses', 'wireshark', 'accept'),
    Rule('router_advertisement_entry_size', 'wireshark', 'accept'),
    Rule('router_solicitation_code', ('dpkt', 'scapy'), 'accept'),
    # A type 41 message's code for its subtype.
    Rule('fmipv4_code', ('wireshark', 'dpkt', 'scapy'), 'accept'),
)
