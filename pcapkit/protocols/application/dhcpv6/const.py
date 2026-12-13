# -*- coding: utf-8 -*-
"""constants for DHCPv6

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.dhcpv6.message_type import MessageType as Enum_MessageType
from pcapkit.const.dhcpv6.ntp_suboption import NTPSuboption as Enum_NTPSuboption
from pcapkit.const.dhcpv6.option import Option as Enum_Option

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['CLIENT_SERVER_LENGTH', 'RELAY_LENGTH', 'FAILOVER_LENGTH', 'OPTION_HEADER_LENGTH', 'RELAY_TYPES',
           'DHCPV4_TYPES', 'FAILOVER_TYPES', 'UNICAST_FLAG', 'RKAP_ALGORITHM', 'RKAP_RDM', 'RKAP_INFO_LENGTH',
           'RKAP_KEY', 'RKAP_HMAC_MD5', 'RECONFIGURE_TYPES', 'LQ_QUERY_LENGTH', 'TIME_SOURCES',
           'SOFTWIRE_CONTAINERS', 'MIN_DOMAIN_PMTU', 'DOMTLS_TRANSPORT', 'DHCPV6_MIMIC_ACCEPT',
           'DHCPV6_MIMIC_FLAG']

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
}  # type: dict[str, frozenset[str]]
