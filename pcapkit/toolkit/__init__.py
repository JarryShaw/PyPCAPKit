# -*- coding: utf-8 -*-
# pylint: disable=unused-import, unused-wildcard-import
"""Compatibility Tools
=========================

.. module:: pcapkit.toolkit

:mod:`pcapkit.toolkit` holds the per-engine adapters that feed the
reassembly and flow tracing of :mod:`pcapkit.foundation`.

"""
# tools for default engine
from pcapkit.toolkit.pcap import (dtls_reassembly, ip_traceflow, ipv4_reassembly, ipv6_reassembly,
                                  sctp_reassembly, sctp_traceflow, tcp_reassembly, tcp_traceflow,
                                  tls_reassembly, udp_reassembly, udp_traceflow)
from pcapkit.toolkit.pcapng import ipv4_reassembly as pcapng_ipv4_reassembly
from pcapkit.toolkit.pcapng import ipv6_reassembly as pcapng_ipv6_reassembly
from pcapkit.toolkit.pcapng import tcp_reassembly as pcapng_tcp_reassembly
from pcapkit.toolkit.pcapng import dtls_reassembly as pcapng_dtls_reassembly
from pcapkit.toolkit.pcapng import sctp_reassembly as pcapng_sctp_reassembly
from pcapkit.toolkit.pcapng import tls_reassembly as pcapng_tls_reassembly
from pcapkit.toolkit.pcapng import udp_reassembly as pcapng_udp_reassembly
from pcapkit.toolkit.pcapng import tcp_traceflow as pcapng_tcp_traceflow
from pcapkit.toolkit.pcapng import udp_traceflow as pcapng_udp_traceflow
from pcapkit.toolkit.pcapng import ip_traceflow as pcapng_ip_traceflow
from pcapkit.toolkit.pcapng import sctp_traceflow as pcapng_sctp_traceflow
from pcapkit.toolkit.pcapng import block2frame as pcapng_block2frame

# # tools for DPKT engine
# from pcapkit.toolkit.dpkt import ipv6_hdr_len as dpkt_ipv6_hdr_len
# from pcapkit.toolkit.dpkt import packet2chain as dpkt_packet2chain
# from pcapkit.toolkit.dpkt import packet2dict as dpkt_packet2dict
# from pcapkit.toolkit.dpkt import ipv4_reassembly as dpkt_ipv4_reassembly
# from pcapkit.toolkit.dpkt import ipv6_reassembly as dpkt_ipv6_reassembly
# from pcapkit.toolkit.dpkt import tcp_reassembly as dpkt_tcp_reassembly
# from pcapkit.toolkit.dpkt import tls_reassembly as dpkt_tls_reassembly
# from pcapkit.toolkit.dpkt import tcp_traceflow as dpkt_tcp_traceflow

# # tools for PyShark engine
# from pcapkit.toolkit.pyshark import packet2dict as pyshark_packet2dict
# from pcapkit.toolkit.pyshark import tcp_traceflow as pyshark_tcp_traceflow

# # tools for Scapy engine
# from pcapkit.toolkit.scapy import packet2chain as scapy_packet2chain
# from pcapkit.toolkit.scapy import packet2dict as scapy_packet2dict
# from pcapkit.toolkit.scapy import ipv4_reassembly as scapy_ipv4_reassembly
# from pcapkit.toolkit.scapy import ipv6_reassembly as scapy_ipv6_reassembly
# from pcapkit.toolkit.scapy import tcp_reassembly as scapy_tcp_reassembly
# from pcapkit.toolkit.scapy import tls_reassembly as scapy_tls_reassembly
# from pcapkit.toolkit.scapy import tcp_traceflow as scapy_tcp_traceflow

# # tools for PyPCAP engine
# from pcapkit.toolkit.pypcap import packet2chain as pypcap_packet2chain
# from pcapkit.toolkit.pypcap import packet2dict as pypcap_packet2dict

# # tools for pcap-ct engine
# from pcapkit.toolkit.pcap_ct import packet2chain as pcap_ct_packet2chain
# from pcapkit.toolkit.pcap_ct import packet2dict as pcap_ct_packet2dict

# # tools for PyPCAPFile engine
# from pcapkit.toolkit.pypcapfile import packet2timestamp as pypcapfile_packet2timestamp
# from pcapkit.toolkit.pypcapfile import ipv4_header as pypcapfile_ipv4_header
# from pcapkit.toolkit.pypcapfile import packet2chain as pypcapfile_packet2chain
# from pcapkit.toolkit.pypcapfile import packet2dict as pypcapfile_packet2dict
# from pcapkit.toolkit.pypcapfile import ipv4_reassembly as pypcapfile_ipv4_reassembly
# from pcapkit.toolkit.pypcapfile import tcp_reassembly as pypcapfile_tcp_reassembly
# from pcapkit.toolkit.pypcapfile import tls_reassembly as pypcapfile_tls_reassembly
# from pcapkit.toolkit.pypcapfile import tcp_traceflow as pypcapfile_tcp_traceflow

__all__ = [
    # default engine
    'ipv4_reassembly', 'ipv6_reassembly', 'tcp_reassembly', 'dtls_reassembly', 'sctp_reassembly',
    'tls_reassembly', 'udp_reassembly', 'tcp_traceflow', 'udp_traceflow', 'ip_traceflow',
    'sctp_traceflow',
    'pcapng_ipv4_reassembly', 'pcapng_ipv6_reassembly', 'pcapng_tcp_reassembly', 'pcapng_dtls_reassembly',
    'pcapng_sctp_reassembly', 'pcapng_tls_reassembly', 'pcapng_udp_reassembly', 'pcapng_tcp_traceflow',
    'pcapng_udp_traceflow', 'pcapng_ip_traceflow', 'pcapng_sctp_traceflow',
    'pcapng_block2frame',

    # # DPKT engine
    # 'dpkt_ipv6_hdr_len', 'dpkt_packet2chain', 'dpkt_packet2dict',
    # 'dpkt_ipv4_reassembly', 'dpkt_ipv6_reassembly', 'dpkt_tcp_reassembly', 'dpkt_tls_reassembly',
    # 'dpkt_tcp_traceflow',

    # # PyShark engine
    # 'pyshark_packet2dict', 'pyshark_tcp_traceflow',

    # # Scapy engine
    # 'scapy_packet2chain', 'scapy_packet2dict',
    # 'scapy_ipv4_reassembly', 'scapy_ipv6_reassembly', 'scapy_tcp_reassembly', 'scapy_tls_reassembly',
    # 'scapy_tcp_traceflow',

    # # PyPCAP engine
    # 'pypcap_packet2chain', 'pypcap_packet2dict',

    # # pcap-ct engine
    # 'pcap_ct_packet2chain', 'pcap_ct_packet2dict',

    # # PyPCAPFile engine
    # 'pypcapfile_packet2timestamp', 'pypcapfile_ipv4_header',
    # 'pypcapfile_packet2chain', 'pypcapfile_packet2dict',
    # 'pypcapfile_ipv4_reassembly', 'pypcapfile_tcp_reassembly', 'pypcapfile_tls_reassembly',
    # 'pypcapfile_tcp_traceflow',
]
