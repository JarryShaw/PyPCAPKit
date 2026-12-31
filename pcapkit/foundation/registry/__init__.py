# -*- coding: utf-8 -*-
"""Registry Management
=========================

.. module:: pcapkit.foundation.registry

This module provides the registry management for :mod:`pcapkit`, as the module
contains various registry points.

"""

from pcapkit.foundation.registry.foundation import *
from pcapkit.foundation.registry.protocols import *

__all__ = [
    'register_extractor_engine',

    'register_dumper',
    'register_extractor_dumper', 'register_traceflow_dumper',

    'register_reassembly_callback', 'register_traceflow_callback',

    'register_extractor_reassembly', 'register_engine_reassembly', 'register_extractor_traceflow',
    'register_engine_traceflow',

    'register_protocol',
    'register_protocol_code',

    'register_linktype',
    'register_pcap', 'register_pcapng',

    'register_ethertype',
    'register_loopback',
    'register_arphrd', 'register_eap_type', 'register_eapol', 'register_frad',
    'register_ieee802_11_management', 'register_ieee802_11_element', 'register_ieee802_11_extension',
    'register_lsap', 'register_mpls', 'register_netlink', 'register_ppp',
    'register_ppp_control', 'register_radiotap', 'register_radiotap_field', 'register_snap_pid',

    'register_transtype',
    'register_ipx',
    'register_icmp_type', 'register_icmpv6_option',
    'register_icmp_object', 'register_icmp_mobility', 'register_icmp_card_option', 'register_icmp_cxtp_message',
    'register_icmp_fmipv4_option',
    'register_ipv4_option', 'register_hip_parameter', 'register_hopopt_option',
    'register_ipv6_opts_option', 'register_ipv6_route_routing', 'register_ipv6_route_srh_tlv',
    'register_mh_message', 'register_mh_option', 'register_mh_extension',
    'register_mh_selector', 'register_mh_multicast',

    'register_apptype',
    'register_tcp', 'register_udp', 'register_sctp', 'register_dccp',
    'register_tcp_option', 'register_tcp_mp_option',
    'register_udp_dstport', 'register_udp_option', 'register_t2',
    'register_sctp_chunk', 'register_sctp_parameter', 'register_sctp_cause',
    'register_dccp_option',

    'register_bgp_message', 'register_bgp_capability', 'register_bgp_attribute',
    'register_dhcp_option', 'register_dhcpv6_option',
    'register_dns_rdata', 'register_dns_option',
    'register_http_frame',
    'register_radius_attribute',
    'register_rsvp_message', 'register_rsvp_object',
    'register_tls_extension', 'register_tls_handshake',

    'register_pcapng_block', 'register_pcapng_option', 'register_pcapng_secrets',
    'register_pcapng_record',
]
