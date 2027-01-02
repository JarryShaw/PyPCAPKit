# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DHCPv6
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DHCPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES', 'DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG']

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of DHCPv6 breaking a rule; any other engine is as
#: unset there, as :ref:`mimic-mode-dhcpv6` says.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.dhcpv6.const` (:issue:`4338`).
DHCPV6_MIMIC_ACCEPT = {
    'prefix_length': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'status_message': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'rapid_commit': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'reconf_accept': frozenset({MimicEngine.SCAPY}),
    'user_class': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'subscriber_id': frozenset({MimicEngine.SCAPY}),
    'url': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'mud_scheme': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'arch_types': frozenset({MimicEngine.SCAPY}),
    'reconf_msg': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'fqdn_mbz': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'fqdn_no_update': frozenset({MimicEngine.SCAPY}),
    'query_flags': frozenset({MimicEngine.WIRESHARK}),
    'response_flags': frozenset({MimicEngine.WIRESHARK}),
    'dhcpv4_msg': frozenset({MimicEngine.WIRESHARK}),
    'ntp_server_none': frozenset({MimicEngine.SCAPY}),
    'ntp_server_many': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'addr_reg_enable': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'connect_flags': frozenset({MimicEngine.WIRESHARK}),
    'dns_flags': frozenset({MimicEngine.WIRESHARK}),
    'relationship_name': frozenset({MimicEngine.WIRESHARK}),
    'relationship_nul': frozenset({MimicEngine.WIRESHARK}),
    'server_flags': frozenset({MimicEngine.WIRESHARK}),
    's46_ea_len': frozenset({MimicEngine.WIRESHARK}),
    's46_prefix4_len': frozenset(),
    's46_ipv4_prefix': frozenset({MimicEngine.WIRESHARK}),
    's46_psid_offset': frozenset(),
    's46_container': frozenset({MimicEngine.WIRESHARK}),
    '4rd_container': frozenset(),
    '4rd_reserved': frozenset(),
    '4rd_pmtu': frozenset(),
    's46_priority': frozenset({MimicEngine.WIRESHARK}),
    'civic_country': frozenset(),
    'civic_value': frozenset(),
    'bootfile_param': frozenset({MimicEngine.WIRESHARK}),
    'geoloc_coordinates': frozenset(),
    'rsoo_options': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'pd_exclude_len': frozenset({MimicEngine.WIRESHARK}),
    'vss_ascii': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'vss_nul': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
    'vss_global': frozenset({MimicEngine.SCAPY}),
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
    'slap_quadrant': frozenset({MimicEngine.WIRESHARK}),
    'dnr_addresses': frozenset({MimicEngine.WIRESHARK}),
    'dnr_key_order': frozenset(),
    'dnr_hint': frozenset({MimicEngine.WIRESHARK}),
    'ani_att': frozenset(),
    'ani_name': frozenset(),
    'dist_manager': frozenset({MimicEngine.WIRESHARK}),
    'ialocator_reserved': frozenset(),
    'ialocator_locator': frozenset(),
}  # type: dict[str, frozenset[MimicEngine]]

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that flag a value
#: its specification allows, by the site of DHCPv6 reading one; under one, the
#: value is warned of and still built, as :ref:`mimic-mode-dhcpv6` says.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.dhcpv6.const` (:issue:`4338`).
DHCPV6_MIMIC_FLAG = {
    'interface_id': frozenset({MimicEngine.WIRESHARK}),
    's46_psid_len': frozenset({MimicEngine.WIRESHARK}),
    'slap_quad_empty': frozenset({MimicEngine.WIRESHARK}),
    'dnr_svc_params': frozenset({MimicEngine.WIRESHARK}),
}  # type: dict[str, frozenset[MimicEngine]]

#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of :data:`DHCPV6_MIMIC_ACCEPT`, and ``'flag'`` for those of
#: :data:`DHCPV6_MIMIC_FLAG` (:issue:`4198`); and ``'client_server'``, at ``'failover'``, for
#: the engines reading a failover message type as the client/server format.
MIMIC_RULES = RuleSet(
    *(Rule(site, engines, Verdict.ACCEPT) for site, engines in DHCPV6_MIMIC_ACCEPT.items() if engines),
    *(Rule(site, engines, Verdict.FLAG) for site, engines in DHCPV6_MIMIC_FLAG.items() if engines),
    # A failover message type, which ``dissect_dhcpv6`` reads as the client/server format, as it reads
    # every type but Relay-forward and Relay-reply (:file:`dissectors/packet-dhcpv6.c`).
    Rule('failover', MimicEngine.WIRESHARK, Verdict.CLIENT_SERVER),
    empty=(site for site in (*DHCPV6_MIMIC_ACCEPT, *DHCPV6_MIMIC_FLAG)
           if not DHCPV6_MIMIC_ACCEPT.get(site) and not DHCPV6_MIMIC_FLAG.get(site)),
)
