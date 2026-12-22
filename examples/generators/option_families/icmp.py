# -*- coding: utf-8 -*-
"""The ``icmpv4-type``, ``icmpv6-type``, ``icmpv6-nd-option``, ``icmp-extension-object``,
``icmp-mobility-subtype``, ``icmp-card-option``, ``icmp-cxtp-message`` and
``icmp-fmipv4-option`` families.

ICMP and ICMPv6 message types, the Neighbor Discovery options of ICMPv6, and the
extension objects, Experimental Mobility subtypes, CARD options and CXTP messages
both read, and the FMIPv4 options ICMPv4 reads.

A family module of :file:`examples/generators/options.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
# Deferring these is the design, as in options.py -- see its module docstring.
# pylint: disable=import-outside-toplevel

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/options.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: The invoking packet an ICMP error message quotes: an IPv4 header and the
#: first eight octets of its UDP datagram [:rfc:`792`].
ICMPV4_QUOTED = (bytes.fromhex('4500001c00010000401100000a0000010a000002')
                 + bytes.fromhex('3039003500080000'))

#: The packet a Photuris message quotes: an IPv4 header and the SPI and sequence
#: number of its ESP header, which its pointer locates [:rfc:`2521#section-2`].
ICMPV4_QUOTED_ESP = (bytes.fromhex('4500003000010000403200000a0000010a000002')
                     + bytes.fromhex('00001000') + bytes.fromhex('00000001'))

#: A router on the quoted packet's network, and another.
ICMPV4_ROUTER = '10.0.0.254'
ICMPV4_ROUTER_2 = '10.0.0.253'

#: A Maximum-Receive-Unit extension of 1500 octets
#: [draft-simpson-ipv6-discov-formats-02 section 2.8].
ICMPV4_MRU = {'type': 14, 'data': (1500).to_bytes(2, 'big')}

#: A CARD Request asking for capabilities too [:rfc:`4066#section-5.1.2.1`].
ICMPV4_CARD = {'type': 138, 'c': True, 'sequence': 1}

#: A CTAR's fields but its type: from the mobile node at 10.0.0.1, naming the access
#: router, asking for an acknowledgement and for the context of FPT 1
#: [:rfc:`4067#section-2.5.1`].
ICMPV4_CTAR = {'a': True, 'previous_address': '10.0.0.1', 'ar_address': ICMPV4_ROUTER, 'sequence': 1,
               'token': bytes(range(1, 5)), 'blocks': [{'fpt': 1, 'length': 0}]}

#: The invoking packet an ICMPv6 error message quotes: an IPv6 header and its
#: UDP header [:rfc:`4443#section-3`].
ICMPV6_QUOTED = (bytes.fromhex('6000000000081140') + bytes(15) + b'\x01' + bytes(15) + b'\x02'
                 + bytes.fromhex('3039003500080000'))

#: Echo arguments shared by both versions. The defaults are all zero and empty,
#: which cannot tell a swapped ``id`` and ``seq``, or a dropped ``data``, apart.
ICMP_ECHO = {'id': 0x1234, 'seq': 0x5678, 'data': b'ping'}
#: The identifier and sequence number alone, for the other ICMP queries.
ICMP_IDS = {'id': 0x1234, 'seq': 0x5678}

#: The multicast address an MLD message names, the all-MLDv2-routers group, and
#: a source address [:rfc:`9777#section-5`].
MLD_GROUP = 'ff02::16'
MLD_SOURCE = '2001:db8::1'

#: An MLDv1 Report or Done [:rfc:`2710#section-3`], whose defaults are all zero.
MLDV1 = {'max_resp_delay': 0x1234, 'multicast_address': MLD_GROUP}

#: A Source Link-layer Address option, on Ethernet [:rfc:`4861#section-4.6.1`].
ND_SLLA = (1, {'link_layer_address': bytes.fromhex('001122334455')})
#: A Prefix Information option's arguments, the L and A flags set [:rfc:`4861#section-4.6.2`].
ND_PREFIX = {'prefix_length': 64, 'l_flag': True, 'a_flag': True, 'valid_lifetime': 2592000,
             'preferred_lifetime': 604800, 'prefix': '2001:db8:1::'}
#: A neighbor's address and a destination redirected [:rfc:`4861#section-4.5`].
ND_TARGET = 'fe80::1'
ND_DESTINATION = '2001:db8::1'


def _icmpv4_registry() -> 'Any':
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    return ICMPv4.__type__


def _icmpv4_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmp.type import Type as Enum_Type
    return {
        Enum_Type.Echo_Reply: dict(ICMP_ECHO),
        Enum_Type.Echo: dict(ICMP_ECHO),
        Enum_Type.Destination_Unreachable: {'data': ICMPV4_QUOTED},
        Enum_Type.Source_Quench: {'data': ICMPV4_QUOTED},
        Enum_Type.Redirect: {'gateway': ICMPV4_ROUTER, 'data': ICMPV4_QUOTED},
        # Two routers, the second least preferred [RFC 1256 section 3].
        Enum_Type.Router_Advertisement: {'lifetime': 1800, 'entries': [
            {'address': ICMPV4_ROUTER, 'preference': 1}, {'address': ICMPV4_ROUTER_2, 'preference': -1},
        ]},
        # An MPLS Label Stack object after the datagram [RFC 4950 section 5].
        Enum_Type.Time_Exceeded: {'data': ICMPV4_QUOTED, 'extension': {'objects': [
            {'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]},
        ]}},
        # Octet 8 of the quoted header is its TTL.
        Enum_Type.Parameter_Problem: {'pointer': 8, 'data': ICMPV4_QUOTED},
        # Milliseconds since midnight UT, 10:00 and after [RFC 792].
        Enum_Type.Timestamp: dict(ICMP_IDS, originate=36000000, receive=36000010, transmit=36000011),
        Enum_Type.Timestamp_Reply: dict(ICMP_IDS, originate=36000000, receive=36000010, transmit=36000011),
        Enum_Type.Information_Request: dict(ICMP_IDS),
        Enum_Type.Information_Reply: dict(ICMP_IDS),
        Enum_Type.Address_Mask_Request: dict(ICMP_IDS, mask='255.255.255.0'),
        Enum_Type.Address_Mask_Reply: dict(ICMP_IDS, mask='255.255.255.0'),
        # A link of 100 Mb/s, in octets per second [RFC 1393 section 2.3].
        Enum_Type.Traceroute: {'id': 0x1234, 'outbound_hop': 3, 'return_hop': 2,
                               'output_link_speed': 12500000, 'output_link_mtu': 1500},
        # Octet 9 of the quoted header is its Protocol.
        Enum_Type.Datagram_Conversion_Error: {'pointer': 9, 'data': ICMPV4_QUOTED},
        Enum_Type.IPv6_Where_Are_You: {'extensions': [ICMPV4_MRU]},
        # Five minutes, in hundredths of seconds.
        Enum_Type.IPv6_I_Am_Here: {'seq': 1, 'lifetime': 30000, 'extensions': [ICMPV4_MRU]},
        Enum_Type.Mobile_Registration_Request: {'lifetime': 300, 'identification': 0x0102030405060708,
                                                'home_agent': '2001:db8::1', 'care_of_address': '2001:db8:1::2'},
        Enum_Type.Mobile_Registration_Reply: {'lifetime': 300, 'identification': 0x0102030405060708},
        Enum_Type.Domain_Name_Request: dict(ICMP_IDS),
        Enum_Type.Domain_Name_Reply: dict(ICMP_IDS, ttl=3600, names=['example.com', 'www.example.com']),
        # Algorithms for TCP port 22 alone [draft-ietf-ipsec-skip-adp-00 section 1].
        Enum_Type.SKIP: {'protocol': 6, 'port': 22, 'kij': [1], 'crypt': [1, 2], 'mac': [1]},
        Enum_Type.Photuris: {'pointer': 20, 'data': ICMPV4_QUOTED_ESP},
        Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby: {
            'subtype': 0, 'body': {'options': [dict(ICMPV4_CARD)]},
        },
        # A probe of an interface of the proxy node, by name [RFC 8335 section 2].
        Enum_Type.Extended_Echo_Request: {'id': 0x1234, 'seq': 1, 'local': True, 'extension': {'objects': [
            {'class_num': 3, 'name': 'eth0'},
        ]}},
        Enum_Type.Extended_Echo_Reply: {'id': 0x1234, 'seq': 1, 'active': True, 'ipv4': True},
    }


def _icmpv4_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    # ``body`` has to be a mapping for ``make`` to dispatch on ``__type__``;
    # a ``bytes`` body is parsed against the schema registry instead.
    return ICMPv4.from_fields(type=code, code=0, body=dict(kwargs))


def _icmpv4_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    return ICMPv4(octets, len(octets))


def _icmp_extract(parsed: 'Any') -> 'Any':
    return parsed.info


def _icmpv4_rebuild(message: 'Any') -> 'Any':
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    return ICMPv4.from_fields(type=message.type, code=message.code, checksum=message.checksum,
                              body=message)


def _icmpv6_registry() -> 'Any':
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    return ICMPv6.__type__


def _icmpv6_overrides() -> 'dict[Any, dict[str, Any]]':
    import ipaddress

    from pcapkit.const.icmpv6.type import Type as Enum_Type
    return {
        Enum_Type.Destination_Unreachable: {'data': ICMPV6_QUOTED},
        # The IPv6 minimum link MTU [RFC 8200 section 5].
        Enum_Type.Packet_Too_Big: {'mtu': 1280, 'data': ICMPV6_QUOTED},
        # An MPLS Label Stack object after the datagram [RFC 4950 section 5].
        Enum_Type.Time_Exceeded: {'data': ICMPV6_QUOTED, 'extension': {'objects': [
            {'class_num': 1, 'entries': [{'label': 16, 's': True, 'ttl': 1}]},
        ]}},
        # Octet 6 of the quoted header is its Next Header.
        Enum_Type.Parameter_Problem: {'pointer': 6, 'data': ICMPV6_QUOTED},
        Enum_Type.Echo_Request: dict(ICMP_ECHO),
        Enum_Type.Echo_Reply: dict(ICMP_ECHO),
        # An MLDv2 Query, which an MLDv1 one is the first 24 octets of; no field
        # picks the version type 130 is shared by.
        Enum_Type.Multicast_Listener_Query: {
            'version': 2, 'max_resp_code': 0x8123, 'multicast_address': MLD_GROUP,
            'flags': 0x5, 's_flag': True, 'qrv': 2, 'qqic': 0x7D, 'sources': [MLD_SOURCE],
        },
        Enum_Type.Multicast_Listener_Report: dict(MLDV1),
        Enum_Type.Multicast_Listener_Done: dict(MLDV1),
        Enum_Type.Version_2_Multicast_Listener_Report: {'flags': 0x8000, 'records': [{
            'record_type': 4, 'multicast_address': MLD_GROUP, 'sources': [MLD_SOURCE], 'aux_data': b'AUX!',
        }]},
        # Neighbor Discovery [RFC 4861 section 4], whose defaults are all zero.
        Enum_Type.Router_Solicitation: {'options': [ND_SLLA]},
        Enum_Type.Router_Advertisement: {
            'cur_hop_limit': 64, 'm_flag': True, 'prf': 1, 'router_lifetime': 1800,
            'reachable_time': 30000, 'retrans_timer': 1000, 'options': [ND_SLLA],
        },
        Enum_Type.Neighbor_Solicitation: {'target_address': ND_TARGET, 'options': [ND_SLLA]},
        Enum_Type.Neighbor_Advertisement: {'r_flag': True, 's_flag': True, 'target_address': ND_TARGET,
                                           'options': [(2, ND_SLLA[1])]},
        Enum_Type.Redirect_Message: {'target_address': ND_TARGET, 'destination_address': ND_DESTINATION,
                                     'options': [(4, {'data': ICMPV6_QUOTED})]},
        # A Command changing the prefixes 2001:db8::/32 matches to 2001:db8:1::/48,
        # each keeping its next 16 bits, a Result requested [RFC 2894 section 3.2].
        Enum_Type.Router_Renumbering: {'r_flag': True, 'operations': [{
            'opcode': 2, 'ordinal': 1, 'match_len': 32, 'min_len': 32, 'max_len': 64, 'match_prefix': '2001:db8::',
            'use_prefixes': [{'use_len': 48, 'keep_len': 16, 'valid_lifetime': 86400,
                              'preferred_lifetime': 14400, 'use_prefix': '2001:db8:1::'}],
        }]},
        # A Node Addresses Query of an IPv6 Subject, for global unicast addresses, and a
        # Reply of one [RFC 4620 sections 4 and 6.3].
        Enum_Type.ICMP_Node_Information_Query: {'qtype': 3, 'g_flag': True, 'a_flag': True, 'nonce': bytes(range(1, 9)),
                                                'subject': ipaddress.ip_address(ND_DESTINATION)},
        Enum_Type.ICMP_Node_Information_Response: {'qtype': 3, 'a_flag': True, 'nonce': bytes(range(1, 9)),
                                                   'addresses': [ND_DESTINATION]},
        # Inverse Neighbor Discovery, with the options it requires [RFC 3122 section 4.3].
        Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message: {'options': [ND_SLLA, (2, ND_SLLA[1])]},
        Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message: {
            'options': [ND_SLLA, (2, ND_SLLA[1]), (10, {'addresses': [ND_DESTINATION]})],
        },
        # Mobile IPv6 [RFC 6275 sections 6.5 to 6.8], the R flag a mobile router sets
        # [RFC 3963 section 7.1]; a Mobile Prefix Advertisement carries a prefix.
        Enum_Type.Home_Agent_Address_Discovery_Request_Message: {'id': 0x1234, 'r_flag': True},
        Enum_Type.Home_Agent_Address_Discovery_Reply_Message: {'id': 0x1234, 'r_flag': True,
                                                               'addresses': [ND_DESTINATION]},
        Enum_Type.Mobile_Prefix_Solicitation: {'id': 0x1234},
        Enum_Type.Mobile_Prefix_Advertisement: {'id': 0x1234, 'm_flag': True, 'o_flag': True,
                                                'options': [(3, dict(ND_PREFIX))]},
        # SEND [RFC 3971 sections 6.4.1 and 6.4.2]: a Solicitation's Identifier is not zero, and
        # its Component of 65535 asks for every certificate of the path.
        Enum_Type.Certification_Path_Solicitation_Message: {'id': 0x1234, 'component': 0xFFFF},
        Enum_Type.Certification_Path_Advertisement_Message: {'id': 0x1234, 'all_components': 1},
        Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby: {
            'subtype': 0, 'body': {'options': [dict(ICMPV4_CARD)]},
        },
        # The default Advertisement Interval [RFC 4286 section 3.1.1], and MLD's
        # default Query Interval and Robustness Variable.
        Enum_Type.Multicast_Router_Advertisement: {'interval': 20, 'query_interval': 125, 'robustness': 2},
        # A Router Solicitation for Proxy Advertisement [RFC 5568 section 6.1.1], short of its
        # Link-Layer Address options, which pcapkit does not decode (#3545).
        Enum_Type.FMIPv6_Messages: {'subtype': 2, 'id': 0x1234},
        # A Locator Update Advertisement of one locator [RFC 6743 section 2].
        Enum_Type.ILNPv6_Locator_Update_Message: {'locators': [
            {'locator': 0x20010DB800000001, 'preference': 10, 'lifetime': 3600},
        ]},
        # A registration by EUI-64, with a Source Link-layer Address option [RFC 6775
        # section 4.4, RFC 8929 section 3.1], and its confirmation as a duplicate.
        Enum_Type.Duplicate_Address_Request: {'lifetime': 10, 'rovr': bytes.fromhex('001122fffe334455'),
                                              'address': ND_DESTINATION, 'options': [ND_SLLA]},
        Enum_Type.Duplicate_Address_Confirmation: {'status': 1, 'lifetime': 10, 'address': ND_DESTINATION,
                                                   'rovr': bytes.fromhex('001122fffe334455')},
        # A seed of the IPv6 Source Address buffering one message, and a 16-bit
        # seed buffering none [RFC 7731 section 6.3].
        Enum_Type.MPL_Control_Message: {'seeds': [
            {'min_seqno': 1, 'buffered': b'\x80'}, {'min_seqno': 2, 'seed_id': 0x1234},
        ]},
        # A probe of an interface of the proxy node, by name [RFC 8335 section 2].
        Enum_Type.Extended_Echo_Request: {'id': 0x1234, 'seq': 1, 'local': True, 'extension': {'objects': [
            {'class_num': 3, 'name': 'eth0'},
        ]}},
        Enum_Type.Extended_Echo_Reply: {'id': 0x1234, 'seq': 1, 'active': True, 'ipv6': True},
    }


def _icmpv6_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    # With no enclosing IPv6 layer to supply the pseudo-header, the checksum is
    # left zero, and the rebuild passes the parsed zero back. A Multicast Router
    # Advertisement's Code is its Advertisement Interval [RFC 4286 section 3.2].
    return ICMPv6.from_fields(type=code, code=kwargs.get('interval', 0), body=dict(kwargs))


def _icmpv6_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    return ICMPv6(octets, len(octets))


def _icmpv6_rebuild(message: 'Any') -> 'Any':
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    return ICMPv6.from_fields(type=message.type, code=message.code, checksum=message.checksum,
                              body=message)


def _nd_option_registry() -> 'Any':
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    return ICMPv6.__option__


def _nd_option_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
    return {
        Enum_NDOption.Source_Link_layer_Address: dict(ND_SLLA[1]),
        Enum_NDOption.Target_Link_layer_Address: dict(ND_SLLA[1]),
        Enum_NDOption.Prefix_Information: dict(ND_PREFIX),
        Enum_NDOption.Redirected_Header: {'data': ICMPV6_QUOTED},
        Enum_NDOption.MTU: {'mtu': 1500},
        Enum_NDOption.Advertisement_Interval_Option: {'interval': 600000},
        Enum_NDOption.Home_Agent_Information_Option: {'preference': 10, 'lifetime': 1800},
        Enum_NDOption.Source_Address_List: {'addresses': ['2001:db8::1', '2001:db8::2']},
        Enum_NDOption.Target_Address_List: {'addresses': ['2001:db8::3']},
        # CGA Parameters holding an rsaEncryption SubjectPublicKeyInfo [RFC 3971 section 5.1].
        Enum_NDOption.CGA_option: {'parameters': {'modifier': bytes(range(16)), 'public_key': bytes.fromhex(
            '3014300d06092a864886f70d0101010500' '0303003000')}},
        Enum_NDOption.RSA_Signature_option: {'key_hash': bytes(range(16)), 'signature': bytes(range(1, 13))},
        Enum_NDOption.Timestamp_option: {'seconds': 0x6553F100, 'fraction': 0x8000},
        Enum_NDOption.Nonce_option: {'nonce': bytes(range(1, 7))},
        # A DER X.501 Name of one RDN, CN=CA [RFC 3971 section 6.4.3].
        Enum_NDOption.Trust_Anchor_option: {'name_type': 1, 'name': bytes.fromhex('300d310b3009060355040313024341')},
        # A DER SEQUENCE holding an INTEGER, standing in for an X.509v3 certificate [RFC 3971 section 6.4.4].
        Enum_NDOption.Certificate_option: {'cert_type': 1, 'certificate': bytes.fromhex('3003020105')},
        Enum_NDOption.Route_Information_Option: {'prefix_length': 48, 'prf': 1, 'lifetime': 3600,
                                                 'prefix': '2001:db8:2::'},
        Enum_NDOption.Recursive_DNS_Server_Option: {'lifetime': 3600,
                                                    'addresses': ['2001:db8::53', '2001:db8::35']},
        # Bit 55, the last of IANA's Private Experimentation bits [RFC 5175 section 5].
        Enum_NDOption.RA_Flags_Extension_Option: {'bits': bytes.fromhex('000000000001')},
        Enum_NDOption.DNS_Search_List_Option: {'lifetime': 3600, 'domain_names': ['example.com', 'example.net']},
        Enum_NDOption.Proxy_Signature: {'key_hash': bytes(range(16, 32)), 'signature': bytes(range(1, 13))},
        Enum_NDOption.Address_Registration_Option: {'p_field': 1, 't_flag': True, 'tid': 5, 'lifetime': 60,
                                                    'rovr': bytes(range(1, 17))},
        Enum_NDOption.NDOption_6LoWPAN_Context_Option: {'context_length': 64, 'c_flag': True, 'cid': 5,
                                                        'lifetime': 60, 'prefix': '2001:db8:6::'},
        Enum_NDOption.Authoritative_Border_Router_Option: {'version': 0x10002, 'lifetime': 60,
                                                           'address': '2001:db8::1'},
        # The E and G flags, EARO support and GHC capable [RFC 8505 section 4.3, RFC 7400 section 3.3].
        Enum_NDOption.NDOption_6LoWPAN_Capability_Indication_Option: {'e_flag': True, 'g_flag': True},
        # An Ed25519 key and signature, Crypto-Type 1 [RFC 8928 section 8.2].
        Enum_NDOption.Crypto_ID_Parameters_Option: {'crypto_type': 1, 'earo_length': 3,
                                                    'public_key': bytes(range(32))},
        Enum_NDOption.NDP_Signature_Option: {'signature': bytes(range(64))},
        Enum_NDOption.DHCP_Captive_Portal: {'uri': b'https://portal.example/api'},
        Enum_NDOption.PREF64_option: {'lifetime': 1800, 'prefix_length': 64, 'prefix': '2001:db8:64::'},
    }


def _nd_option_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _nd_option_message([(code, dict(kwargs))])


def _nd_option_message(options: 'Any') -> 'Any':
    """A Router Advertisement carrying ``options``, the message most of them go in."""
    from pcapkit.const.icmpv6.type import Type as Enum_Type
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    return ICMPv6.from_fields(type=Enum_Type.Router_Advertisement, code=0,
                              body={'cur_hop_limit': 64, 'options': options})


def _nd_option_extract(parsed: 'Any') -> 'Any':
    return parsed.info.options


def _object_registry() -> 'Any':
    from pcapkit.protocols.internet.icmp.protocol import ICMP
    return ICMP.__object__


def _object_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
    return {
        # Label 16, S set, TTL 1 [RFC 4950 section 5].
        Enum_ExtensionClass.MPLS_Label_Stack_Class: {'entries': [{'label': 16, 's': True, 'ttl': 1}]},
        # The incoming interface, by every piece [RFC 5837 section 4.1].
        Enum_ExtensionClass.Interface_Information_Object: {
            'role': 0, 'if_index': 7, 'address': {'address': ICMPV4_ROUTER}, 'name': {'name': 'eth0'},
            'mtu': 1500,
        },
        Enum_ExtensionClass.Interface_Identification_Object: {'name': 'eth0'},
        # A limit exceeded at the quoted UDP header [RFC 8883 section 3.1].
        Enum_ExtensionClass.Extended_Information: {'pointer': 40},
        # draft-fenner-intarea-extended-icmp-hostid-01 section 3.1.
        Enum_ExtensionClass.Node_Identification_Object: {'address': ICMPV4_ROUTER, 'name': 'node'},
        # A request's placeholder for the IPv6 and ICMPv6 headers it reflects
        # [draft-ietf-6man-icmpv6-reflection-19 section 4].
        Enum_ExtensionClass.Reflect_All: {'data': bytes(48)},
        # A 4-bit role, the outgoing interface [draft-mitchell-intarea-rfc5837bis-02 section 5.1].
        Enum_ExtensionClass.Extended_Interface_Information_Object: {'role': 2, 'if_index': 7},
    }


def _object_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _object_message([dict(kwargs, class_num=code)])


def _object_message(objects: 'Any') -> 'Any':
    """``objects`` in an extension structure, after a message their specifications append them to.

    An Interface Identification Object goes in an Extended Echo Request
    [:rfc:`8335#section-2`], an Extended Information Object after the datagram
    of an ICMPv6 Destination Unreachable message of code 8 [:rfc:`8883#section-3.1`],
    a Reflect All Object in an ICMPv6 Extended Echo Request
    [draft-ietf-6man-icmpv6-reflection-19 section 4], and every other object
    after the datagram of a Time Exceeded message [:rfc:`4884#section-4.1`].

    """
    from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    first = objects[0]
    extension = {'objects': list(objects)}
    code = first['class_num'] if isinstance(first, dict) else first.class_num
    if code == Enum_ExtensionClass.Interface_Identification_Object:
        return ICMPv4.from_fields(type=42, code=0, body={'id': 0x1234, 'seq': 1, 'local': True,
                                                         'extension': extension})
    if code == Enum_ExtensionClass.Extended_Information:
        return ICMPv6.from_fields(type=1, code=8, body={'data': ICMPV6_QUOTED, 'extension': extension})
    if code == Enum_ExtensionClass.Reflect_All:
        return ICMPv6.from_fields(type=160, code=0, body={'id': 0x1234, 'seq': 1, 'local': True,
                                                          'extension': extension})
    return ICMPv4.from_fields(type=11, code=0, body={'data': ICMPV4_QUOTED, 'extension': extension})


def _object_parse(octets: 'bytes') -> 'Any':
    """``octets`` as the message :func:`_object_message` made: ICMPv6 for its types 1 and 160."""
    return _icmpv6_parse(octets) if octets[0] in (1, 160) else _icmpv4_parse(octets)


def _object_extract(parsed: 'Any') -> 'Any':
    return parsed.info.extension.objects


def _mobility_registry() -> 'Any':
    from pcapkit.protocols.internet.icmp.protocol import ICMP
    return ICMP.__mobility__


def _mobility_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as Enum_CXTPMessageType
    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
    # Link-layer addresses of an access point, the NAR and the MN [RFC 4988 section 6.1].
    access_point = {'type': 20, 'code': 1, 'lla': bytes.fromhex('0200005e0002')}
    nar = {'type': 20, 'code': 3, 'lla': bytes.fromhex('0200005e0003')}
    mn = {'type': 20, 'code': 2, 'lla': bytes.fromhex('0200005e0001')}
    return {
        Enum_MobilitySubtype.CARD: {'options': [dict(ICMPV4_CARD)]},
        Enum_MobilitySubtype.CXTP: dict(ICMPV4_CTAR, type=Enum_CXTPMessageType.CTAR),
        # The identifier a reply copies, and the options each message must carry
        # [RFC 4988 sections 5.3 to 5.6].
        Enum_MobilitySubtype.RtSolPr_for_IPv4: {'id': 1, 'options': [dict(access_point)]},
        Enum_MobilitySubtype.PrRtAdv_for_IPv4: {'id': 1, 'options': [
            dict(access_point), nar, {'type': 21, 'code': 3, 'address': ICMPV4_ROUTER}]},
        Enum_MobilitySubtype.HI_for_IPv4: {'s': True, 'u': True, 'id': 1, 'options': [
            mn, {'type': 21, 'code': 1, 'address': '10.0.0.1'}]},
        Enum_MobilitySubtype.HAck_for_IPv4: {'id': 1},
        # An FMIPv6 message's identifier, and an HI's flags [RFC 4068 sections 6.1.1 to 6.2.2].
        Enum_MobilitySubtype.RtSolPr: {'id': 1},
        Enum_MobilitySubtype.PrRtAdv: {'id': 1},
        Enum_MobilitySubtype.HI: {'s_flag': True, 'u_flag': True, 'id': 1},
        Enum_MobilitySubtype.HAck: {'id': 1},
    }


def _mobility_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    # NOTE: A subtype not decoded has no body, its octets the message's own, so its
    # message is made without one.
    if code not in _mobility_registry():
        return _mobility_message((code, None))
    return _mobility_message((code, dict(kwargs)))


def _mobility_message(pair: 'Any') -> 'Any':
    """An Experimental Mobility message of a ``(subtype, body)`` pair [:rfc:`4065#section-8`]: of
    ICMPv6 for an FMIPv6 subtype, which ICMPv6 alone carries [:rfc:`4068#section-6`]."""
    from pcapkit.protocols.internet.icmp.const import FMIPV6_CODES
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    subtype, body = pair
    if subtype in FMIPV6_CODES:
        return ICMPv6.from_fields(type=150, code=0, body={'subtype': subtype, 'body': body})
    return ICMPv4.from_fields(type=41, code=0, body={'subtype': subtype, 'body': body})


def _mobility_parse(octets: 'bytes') -> 'Any':
    """``octets`` as the message :func:`_mobility_message` made: ICMPv6 for its type 150."""
    return _icmpv6_parse(octets) if octets[0] == 150 else _icmpv4_parse(octets)


def _mobility_extract(parsed: 'Any') -> 'Any':
    return parsed.info.subtype, parsed.info.body


def _card_option_registry() -> 'Any':
    from pcapkit.protocols.internet.icmp.protocol import ICMP
    return ICMP.__card_option__


def _card_option_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmp.card_option_type import CARDOptionType as Enum_CARDOptionType
    return {
        # A key hash and four octets of signature, filling three 8-octet units
        # [RFC 3971 section 5.2].
        Enum_CARDOptionType.CARD_MN_AR_signature_option: {'key_hash': bytes(range(16)), 'signature': b'sig!'},
        # A sub-option of type 1 and three octets of data, padded to the 8-octet unit
        # [RFC 4066 section 5.1.3].
        Enum_CARDOptionType.CARD_Request_option: {'c': True, 'sequence': 1,
                                                  'sub_options': [{'type': 1, 'data': b'abc'}]},
        # The last message of a reply [RFC 4066 section 5.1.2.2].
        Enum_CARDOptionType.CARD_Reply_option: {'l': True, 'sequence': 1},
    }


def _card_option_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.const.icmp.card_option_type import CARDOptionType as Enum_CARDOptionType
    options = [dict(kwargs, type=code)]
    # An access router signs its CARD Reply [RFC 4066 section 6.3].
    if code == Enum_CARDOptionType.CARD_Reply_option:
        options.append(dict(_card_option_overrides()[Enum_CARDOptionType.CARD_MN_AR_signature_option], type=137))
    return _card_option_message(options)


def _card_option_message(options: 'Any') -> 'Any':
    """A CARD message of ``options`` [:rfc:`4066#section-5.1.1`]."""
    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
    return _mobility_message((Enum_MobilitySubtype.CARD, {'options': list(options)}))


def _card_option_extract(parsed: 'Any') -> 'Any':
    return parsed.info.body.options


def _cxtp_message_registry() -> 'Any':
    from pcapkit.protocols.internet.icmp.protocol import ICMP
    return ICMP.__cxtp_message__


def _cxtp_message_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as Enum_CXTPMessageType
    return {
        Enum_CXTPMessageType.CTAR: dict(ICMPV4_CTAR),
        # A context data block of FPT 1 not transferred, for a context-specific reason
        # [RFC 4067 section 2.5.2].
        Enum_CXTPMessageType.CTAA: {'previous_address': ICMPV4_ROUTER, 'statuses': [{'fpt': 1, 'status': 1}]},
    }


def _cxtp_message_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _cxtp_message_message(dict(kwargs, type=code))


def _cxtp_message_message(message: 'Any') -> 'Any':
    """A CXTP message, ``message``, on the MN-AR interface [:rfc:`4067#section-3.2`]."""
    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
    return _mobility_message((Enum_MobilitySubtype.CXTP, message))


def _cxtp_message_extract(parsed: 'Any') -> 'Any':
    return parsed.info.body


def _fmipv4_option_registry() -> 'Any':
    from pcapkit.protocols.internet.icmp.protocol import ICMP
    return ICMP.__fmipv4_option__


def _fmipv4_option_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as Enum_FMIPv4OptionType
    return {
        # The MN's 6-octet address, which a PadN option pads to two units [RFC 4988 section 6.1].
        Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format: {'code': 2, 'lla': bytes.fromhex('0200005e0001')},
        # The NAR's IP address and the length of its prefix [RFC 4988 sections 6.2 and 6.3].
        Enum_FMIPv4OptionType.New_IPv4_Address: {'code': 3, 'address': ICMPV4_ROUTER},
        Enum_FMIPv4OptionType.New_Router_Prefix_Information: {'prefix_length': 24},
    }


def _fmipv4_option_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _fmipv4_option_message([dict(kwargs, type=code)])


def _fmipv4_option_message(options: 'Any') -> 'Any':
    """An FMIPv4 HAck message of ``options``, which needs none [:rfc:`4988#section-5.6`]."""
    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
    return _mobility_message((Enum_MobilitySubtype.HAck_for_IPv4, {'id': 1, 'options': list(options)}))


def _fmipv4_option_extract(parsed: 'Any') -> 'Any':
    return parsed.info.body.options


#: The families this module adds.
FAMILIES = (
    # NOTE: The ICMP families write no capture; their wire form is pinned against
    # their specifications by test_option_generator_icmp_2560_unit instead.
    generator.Family('icmpv4-type', _icmpv4_registry, _icmpv4_overrides,
                     _icmpv4_build, _icmpv4_parse, _icmp_extract, _icmpv4_rebuild,
                     capture=None, envelope=None),
    generator.Family('icmpv6-type', _icmpv6_registry, _icmpv6_overrides,
                     _icmpv6_build, _icmpv6_parse, _icmp_extract, _icmpv6_rebuild,
                     capture=None, envelope=None),
    generator.Family('icmpv6-nd-option', _nd_option_registry, _nd_option_overrides,
                     _nd_option_build, _icmpv6_parse, _nd_option_extract, _nd_option_message,
                     capture=None, envelope=None),
    # The maps on the ICMP base, which ICMPv4 and ICMPv6 read, each case built
    # through ICMPv4 but an object of ICMPv6 alone.
    generator.Family('icmp-extension-object', _object_registry, _object_overrides,
                     _object_build, _object_parse, _object_extract, _object_message,
                     capture=None, envelope=None),
    generator.Family('icmp-mobility-subtype', _mobility_registry, _mobility_overrides,
                     _mobility_build, _mobility_parse, _mobility_extract, _mobility_message,
                     capture=None, envelope=None),
    generator.Family('icmp-card-option', _card_option_registry, _card_option_overrides,
                     _card_option_build, _icmpv4_parse, _card_option_extract, _card_option_message,
                     capture=None, envelope=None),
    generator.Family('icmp-cxtp-message', _cxtp_message_registry, _cxtp_message_overrides,
                     _cxtp_message_build, _icmpv4_parse, _cxtp_message_extract, _cxtp_message_message,
                     capture=None, envelope=None),
    generator.Family('icmp-fmipv4-option', _fmipv4_option_registry, _fmipv4_option_overrides,
                     _fmipv4_option_build, _icmpv4_parse, _fmipv4_option_extract, _fmipv4_option_message,
                     capture=None, envelope=None),
)
