# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DHCPv6
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DHCPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES', 'DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG']

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of DHCPv6 breaking a rule; any other engine is as
#: unset there, as the DHCPv6 page's Mimic Mode table says.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.dhcpv6.const` (:issue:`4338`).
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
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.dhcpv6.const` (:issue:`4338`).
DHCPV6_MIMIC_FLAG = {
    'interface_id': frozenset({'wireshark'}),
    's46_psid_len': frozenset({'wireshark'}),
    'slap_quad_empty': frozenset({'wireshark'}),
    'dnr_svc_params': frozenset({'wireshark'}),
}  # type: dict[str, frozenset[str]]

#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of :data:`DHCPV6_MIMIC_ACCEPT`, and ``'flag'`` for those of
#: :data:`DHCPV6_MIMIC_FLAG` (:issue:`4198`); and ``'client_server'``, at ``'failover'``, for
#: the engines reading a failover message type as the client/server format.
MIMIC_RULES = RuleSet(
    *(Rule(site, engines, 'accept') for site, engines in DHCPV6_MIMIC_ACCEPT.items() if engines),
    *(Rule(site, engines, 'flag') for site, engines in DHCPV6_MIMIC_FLAG.items() if engines),
    # A failover message type, which ``dissect_dhcpv6`` reads as the client/server format, as it reads
    # every type but Relay-forward and Relay-reply (:file:`dissectors/packet-dhcpv6.c`).
    Rule('failover', 'wireshark', 'client_server'),
    empty=(site for site in (*DHCPV6_MIMIC_ACCEPT, *DHCPV6_MIMIC_FLAG)
           if not DHCPV6_MIMIC_ACCEPT.get(site) and not DHCPV6_MIMIC_FLAG.get(site)),
)
