# -*- coding: utf-8 -*-
"""constants for DHCPv6

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.dhcpv6.message_type import MessageType as Enum_MessageType
from pcapkit.const.dhcpv6.ntp_suboption import NTPSuboption as Enum_NTPSuboption
from pcapkit.const.dhcpv6.option import Option as Enum_Option
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Optional


__all__ = ['CLIENT_SERVER_LENGTH', 'RELAY_LENGTH', 'FAILOVER_LENGTH', 'OPTION_HEADER_LENGTH', 'RELAY_TYPES',
           'DHCPV4_TYPES', 'FAILOVER_TYPES', 'UNICAST_FLAG', 'RKAP_ALGORITHM', 'RKAP_RDM', 'RKAP_INFO_LENGTH',
           'RKAP_KEY', 'RKAP_HMAC_MD5', 'RECONFIGURE_TYPES', 'LQ_QUERY_LENGTH', 'TIME_SOURCES',
           'SOFTWIRE_CONTAINERS', 'MIN_DOMAIN_PMTU', 'GEOLOC_LENGTH', 'GEOLOC_VERSION', 'GEOLOC_DATUMS',
           'VSS_NVT_ASCII', 'VSS_VPN_ID', 'VSS_GLOBAL', 'VPN_ID_LENGTH', 'KRB_KDC_LENGTH', 'KRB_TRANSPORT_RESERVED',
           'MPL_PARAMETERS', 'PREFIX64_MULTICAST_LENGTHS', 'PREFIX64_UNICAST_LENGTHS', 'DNR_HINTS', 'DOMTLS_TRANSPORT',
           'DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG']

#: Length of a client/server message's header, its msg-type and
#: transaction-id (:rfc:`9915#section-8`).
CLIENT_SERVER_LENGTH = 4
#: Length of a relay agent/server message's header, its msg-type, hop-count,
#: link-address and peer-address (:rfc:`9915#section-9`).
RELAY_LENGTH = 34
#: Length of a failover message's header, its msg-type, transaction-id and
#: sent-time (:rfc:`8156#section-5.2`).
FAILOVER_LENGTH = 8
#: Length of an option's option-code and option-len (:rfc:`9915#section-21.1`).
OPTION_HEADER_LENGTH = 4

#: The message types of the relay agent/server format (:rfc:`9915#section-9`).
RELAY_TYPES = frozenset({Enum_MessageType.RELAY_FORW, Enum_MessageType.RELAY_REPL})
#: The message types whose header carries flags where a transaction-id is
#: (:rfc:`7341#section-6`).
DHCPV4_TYPES = frozenset({Enum_MessageType.DHCPV4_QUERY, Enum_MessageType.DHCPV4_RESPONSE})
#: The message types of the failover format (:rfc:`8156#section-5.2`), BNDUPD
#: to CONTACT.
FAILOVER_TYPES = frozenset({
    Enum_MessageType.BNDUPD, Enum_MessageType.BNDREPLY, Enum_MessageType.POOLREQ, Enum_MessageType.POOLRESP,
    Enum_MessageType.UPDREQ, Enum_MessageType.UPDREQALL, Enum_MessageType.UPDDONE, Enum_MessageType.CONNECT,
    Enum_MessageType.CONNECTREPLY, Enum_MessageType.DISCONNECT, Enum_MessageType.STATE, Enum_MessageType.CONTACT,
})
#: The Unicast flag of a DHCPv4-query's flags, their first bit (:rfc:`7341#section-6.3`).
UNICAST_FLAG = 0x800000

#: The algorithm and replay detection method of the Reconfiguration Key
#: Authentication Protocol, HMAC-MD5 and a monotonically increasing value
#: (:rfc:`9915#section-20.4.1`).
RKAP_ALGORITHM = 1
#: As :data:`RKAP_ALGORITHM`.
RKAP_RDM = 0
#: Length of its authentication information, a Type and a 16-octet Value.
RKAP_INFO_LENGTH = 17
#: The Type of the Value carrying a reconfigure key, in a Reply.
RKAP_KEY = 1
#: The Type of the Value carrying an HMAC-MD5 digest, in a Reconfigure.
RKAP_HMAC_MD5 = 2

#: The message types the Reconfigure Message option may name, Renew, Rebind and
#: Information-request (:rfc:`9915#section-21.19`).
RECONFIGURE_TYPES = frozenset({Enum_MessageType.RENEW, Enum_MessageType.REBIND,
                               Enum_MessageType.INFORMATION_REQUEST})
#: Length of the OPTION_LQ_QUERY option's query-type and link-address
#: (:rfc:`5007#section-4.1.2.1`).
LQ_QUERY_LENGTH = 17
#: The time source suboptions of the NTP Server option, of which it carries one
#: (:rfc:`5908#section-4`).
TIME_SOURCES = frozenset({Enum_NTPSuboption.NTP_SUBOPTION_SRV_ADDR, Enum_NTPSuboption.NTP_SUBOPTION_MC_ADDR,
                          Enum_NTPSuboption.NTP_SUBOPTION_SRV_FQDN})
#: How many of each option a softwire container option carries, by its code, as
#: the least and the most, :data:`None` for no most (:rfc:`7598#section-6`,
#: :rfc:`7600#section-4.9`).
SOFTWIRE_CONTAINERS = {
    Enum_Option.OPTION_S46_CONT_MAPE: {
        Enum_Option.OPTION_S46_RULE: (1, None), Enum_Option.OPTION_S46_BR: (1, None),
        Enum_Option.OPTION_S46_DMR: (0, 0), Enum_Option.OPTION_S46_V4V6BIND: (0, 0),
    },
    Enum_Option.OPTION_S46_CONT_MAPT: {
        Enum_Option.OPTION_S46_RULE: (1, None), Enum_Option.OPTION_S46_BR: (0, 0),
        Enum_Option.OPTION_S46_DMR: (1, 1), Enum_Option.OPTION_S46_V4V6BIND: (0, 0),
    },
    Enum_Option.OPTION_S46_CONT_LW: {
        Enum_Option.OPTION_S46_RULE: (0, 0), Enum_Option.OPTION_S46_BR: (1, None),
        Enum_Option.OPTION_S46_DMR: (0, 0), Enum_Option.OPTION_S46_V4V6BIND: (0, 1),
    },
    Enum_Option.OPTION_4RD: {
        Enum_Option.OPTION_4RD_MAP_RULE: (1, None), Enum_Option.OPTION_4RD_NON_MAP_RULE: (0, 1),
    },
}  # type: dict[int, dict[int, tuple[int, Optional[int]]]]
#: The least Domain PMTU of a 4rd domain, in octets (:rfc:`7600#section-4.2`).
MIN_DOMAIN_PMTU = 1280
#: Length of the GeoLoc option of the one version its specification lays out
#: (:rfc:`6225#section-2.1`).
GEOLOC_LENGTH = 16
#: As :data:`GEOLOC_LENGTH`, its version.
GEOLOC_VERSION = 1
#: The map datums of the GeoLoc option whose coordinates lie within 90 degrees of
#: latitude and 180 of longitude, WGS84, NAD83 with NAVD88 and NAD83 with MLLW
#: (:rfc:`6225#section-2.3`).
GEOLOC_DATUMS = frozenset({1, 2, 3})
#: The types of the Virtual Subnet Selection option whose VSS information is laid
#: out, an NVT ASCII VPN identifier, an RFC 2685 VPN-ID and none, for the global,
#: default VPN (:rfc:`6607#section-3.5`).
VSS_NVT_ASCII = 0
#: As :data:`VSS_NVT_ASCII`.
VSS_VPN_ID = 1
#: As :data:`VSS_NVT_ASCII`.
VSS_GLOBAL = 255
#: Length of an RFC 2685 VPN-ID (:rfc:`6607#section-3.5`).
VPN_ID_LENGTH = 7
#: Length of the Kerberos KDC option before its realm name, its priority, weight,
#: transport type, port number and KDC IPv6 address (:rfc:`6784#section-3.4`).
KRB_KDC_LENGTH = 23
#: The reserved transport types of the Kerberos KDC option (:rfc:`6784#section-3.4`).
KRB_TRANSPORT_RESERVED = frozenset({0, 255})
#: The parameters of the MPL Parameter Configuration option after its flags, in
#: order, each as the field of its data model, its name, its octets and whether 0
#: and the largest value those hold are reserved (:rfc:`7774#section-2.1`).
MPL_PARAMETERS = (
    ('tunit', 'TUNIT', 1, True), ('se_lifetime', 'SE_LIFETIME', 2, True), ('dm_k', 'DM_K', 1, False),
    ('dm_imin', 'DM_IMIN', 2, True), ('dm_imax', 'DM_IMAX', 1, True), ('dm_t_exp', 'DM_T_EXP', 2, True),
    ('c_k', 'C_K', 1, False), ('c_imin', 'C_IMIN', 2, True), ('c_imax', 'C_IMAX', 1, True),
    ('c_t_exp', 'C_T_EXP', 2, True),
)  # type: tuple[tuple[str, str, int, bool], ...]
#: The lengths the multicast prefixes of the OPTION_V6_PREFIX64 option take, in
#: bits, none and 96 (:rfc:`8115#section-3`).
PREFIX64_MULTICAST_LENGTHS = frozenset({0, 96})
#: As :data:`PREFIX64_MULTICAST_LENGTHS`, its unicast prefix, none and those of
#: :rfc:`6052#section-2.2`.
PREFIX64_UNICAST_LENGTHS = frozenset({0, 32, 40, 48, 56, 64, 96})
#: The SvcParamKeys the service parameters of the DHCPv6 Encrypted DNS option must
#: not carry, by their names (:rfc:`9463#section-4.1`, :rfc:`9460#section-14.3.2`).
DNR_HINTS = {4: 'ipv4hint', 6: 'ipv6hint'}  # type: dict[int, str]
#: The DomTLS bit of a distribution manager option's Supported Transport, which
#: it must set (:rfc:`9527#section-4.4`).
DOMTLS_TRANSPORT = 0x0001

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of DHCPv6 breaking a rule; any other engine is as
#: unset there, as the DHCPv6 page's Mimic Mode table says.
DHCPV6_MIMIC_ACCEPT = {
    'prefix_length': frozenset({'wireshark', 'scapy'}),
    'status_message': frozenset({'wireshark', 'scapy'}),
    'rapid_commit': frozenset({'wireshark', 'scapy'}),
    'reconf_accept': frozenset({'scapy'}),
    'user_class': frozenset({'wireshark', 'scapy'}),
    'subscriber_id': frozenset({'scapy'}),
    'url': frozenset({'wireshark', 'scapy'}),
    'mud_scheme': frozenset({'wireshark', 'scapy'}),
    'arch_types': frozenset({'scapy'}),
    'reconf_msg': frozenset({'wireshark', 'scapy'}),
    'fqdn_mbz': frozenset({'wireshark', 'scapy'}),
    'fqdn_no_update': frozenset({'scapy'}),
    'query_flags': frozenset({'wireshark'}),
    'response_flags': frozenset({'wireshark'}),
    'dhcpv4_msg': frozenset({'wireshark'}),
    'ntp_server_none': frozenset({'scapy'}),
    'ntp_server_many': frozenset({'wireshark', 'scapy'}),
    'addr_reg_enable': frozenset({'wireshark', 'scapy'}),
    'connect_flags': frozenset({'wireshark'}),
    'dns_flags': frozenset({'wireshark'}),
    'relationship_name': frozenset({'wireshark'}),
    'relationship_nul': frozenset({'wireshark'}),
    'server_flags': frozenset({'wireshark'}),
    's46_ea_len': frozenset({'wireshark'}),
    's46_prefix4_len': frozenset(),
    's46_ipv4_prefix': frozenset({'wireshark'}),
    's46_psid_offset': frozenset(),
    's46_container': frozenset({'wireshark'}),
    '4rd_container': frozenset(),
    '4rd_reserved': frozenset(),
    '4rd_pmtu': frozenset(),
    's46_priority': frozenset({'wireshark'}),
    'civic_country': frozenset(),
    'civic_value': frozenset(),
    'bootfile_param': frozenset({'wireshark'}),
    'geoloc_coordinates': frozenset(),
    'rsoo_options': frozenset({'wireshark', 'scapy'}),
    'pd_exclude_len': frozenset({'wireshark'}),
    'vss_ascii': frozenset({'wireshark', 'scapy'}),
    'vss_nul': frozenset({'wireshark', 'scapy'}),
    'vss_global': frozenset({'scapy'}),
    'rdnss_reserved': frozenset(),
    'rdnss_prf': frozenset(),
    'rdnss_names': frozenset(),
    'krb_transport': frozenset(),
    'radius_attributes': frozenset(),
    'addrsel_reserved': frozenset(),
    'mpl_reserved': frozenset(),
    'mpl_value': frozenset(),
    'prefix64_length': frozenset(),
    'sztp_uri': frozenset(),
    'slap_quadrant': frozenset({'wireshark'}),
    'dnr_addresses': frozenset({'wireshark'}),
    'dnr_key_order': frozenset(),
    'dnr_hint': frozenset({'wireshark'}),
    'ani_att': frozenset(),
    'ani_name': frozenset(),
    'dist_manager': frozenset({'wireshark'}),
    'ialocator_reserved': frozenset(),
    'ialocator_locator': frozenset(),
}  # type: dict[str, frozenset[str]]

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that flag a value
#: its specification allows, by the site of DHCPv6 reading one; under one, the
#: value is warned of and still built, as the Mimic Mode table says.
DHCPV6_MIMIC_FLAG = {
    'interface_id': frozenset({'wireshark'}),
    's46_psid_len': frozenset({'wireshark'}),
    'slap_quad_empty': frozenset({'wireshark'}),
    'dnr_svc_params': frozenset({'wireshark'}),
}  # type: dict[str, frozenset[str]]

#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of :data:`DHCPV6_MIMIC_ACCEPT`, and ``'flag'``
#: for those of :data:`DHCPV6_MIMIC_FLAG` (:issue:`4198`).
_DHCPV6_MIMIC = RuleSet(
    *(Rule(site, engines, 'accept') for site, engines in DHCPV6_MIMIC_ACCEPT.items() if engines),
    *(Rule(site, engines, 'flag') for site, engines in DHCPV6_MIMIC_FLAG.items() if engines),
    empty=(site for site in (*DHCPV6_MIMIC_ACCEPT, *DHCPV6_MIMIC_FLAG)
           if not DHCPV6_MIMIC_ACCEPT.get(site) and not DHCPV6_MIMIC_FLAG.get(site)),
)
