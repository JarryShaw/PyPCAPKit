# -*- coding: utf-8 -*-
# pylint: disable=unused-import,unused-wildcard-import,wildcard-import
"""Library Index
===================

.. module:: pcapkit.all

:mod:`pcapkit.all` gathers the public names of the :mod:`pcapkit`
subpackages, bar :mod:`pcapkit.vendor`, into one namespace, with the
``packet2chain``, ``packet2dict``, header, reassembly and flow tracing
helpers of each third-party engine's :mod:`~pcapkit.toolkit` module
prefixed by the module's name, such as ``scapy_packet2dict`` and
``pcap_ct_tcp_traceflow``.

.. versionchanged:: 1.13.0

   Gathers the PyPCAP, pcap-ct and PyPCAPFile helpers, and DPKT's and
   Scapy's ``sctp_reassembly`` (:issue:`4485`, :issue:`4489`).

"""
from __future__ import annotations

from pcapkit import const
from pcapkit.corekit import *
from pcapkit.dumpkit import *
from pcapkit.foundation import *
from pcapkit.interface import *
from pcapkit.protocols import *
from pcapkit.toolkit import *
from pcapkit.utilities import *  # pylint: disable=redefined-builtin

#from pcapkit import vendor

# tools for Scapy engine
from pcapkit.toolkit.scapy import packet2chain as scapy_packet2chain  # isort: skip
from pcapkit.toolkit.scapy import packet2dict as scapy_packet2dict  # isort: skip
from pcapkit.toolkit.scapy import ipv4_reassembly as scapy_ipv4_reassembly  # isort: skip
from pcapkit.toolkit.scapy import ipv6_reassembly as scapy_ipv6_reassembly  # isort: skip
from pcapkit.toolkit.scapy import tcp_reassembly as scapy_tcp_reassembly  # isort: skip
from pcapkit.toolkit.scapy import sctp_reassembly as scapy_sctp_reassembly  # isort: skip
from pcapkit.toolkit.scapy import tls_reassembly as scapy_tls_reassembly  # isort: skip
from pcapkit.toolkit.scapy import tcp_traceflow as scapy_tcp_traceflow  # isort: skip
from pcapkit.toolkit.scapy import udp_traceflow as scapy_udp_traceflow  # isort: skip
from pcapkit.toolkit.scapy import ip_traceflow as scapy_ip_traceflow  # isort: skip
from pcapkit.toolkit.scapy import sctp_traceflow as scapy_sctp_traceflow  # isort: skip

# tools for DPKT engine
from pcapkit.toolkit.dpkt import ipv6_hdr_len as dpkt_ipv6_hdr_len  # isort: skip
from pcapkit.toolkit.dpkt import packet2chain as dpkt_packet2chain  # isort: skip
from pcapkit.toolkit.dpkt import packet2dict as dpkt_packet2dict  # isort: skip
from pcapkit.toolkit.dpkt import ipv4_reassembly as dpkt_ipv4_reassembly  # isort: skip
from pcapkit.toolkit.dpkt import ipv6_reassembly as dpkt_ipv6_reassembly  # isort: skip
from pcapkit.toolkit.dpkt import tcp_reassembly as dpkt_tcp_reassembly  # isort: skip
from pcapkit.toolkit.dpkt import sctp_reassembly as dpkt_sctp_reassembly  # isort: skip
from pcapkit.toolkit.dpkt import tls_reassembly as dpkt_tls_reassembly  # isort: skip
from pcapkit.toolkit.dpkt import tcp_traceflow as dpkt_tcp_traceflow  # isort: skip
from pcapkit.toolkit.dpkt import udp_traceflow as dpkt_udp_traceflow  # isort: skip
from pcapkit.toolkit.dpkt import ip_traceflow as dpkt_ip_traceflow  # isort: skip
from pcapkit.toolkit.dpkt import sctp_traceflow as dpkt_sctp_traceflow  # isort: skip

# tools for PyShark engine
from pcapkit.toolkit.pyshark import packet2dict as pyshark_packet2dict  # isort: skip
from pcapkit.toolkit.pyshark import tcp_traceflow as pyshark_tcp_traceflow  # isort: skip
from pcapkit.toolkit.pyshark import udp_traceflow as pyshark_udp_traceflow  # isort: skip
from pcapkit.toolkit.pyshark import ip_traceflow as pyshark_ip_traceflow  # isort: skip
from pcapkit.toolkit.pyshark import sctp_traceflow as pyshark_sctp_traceflow  # isort: skip

# tools for PyPCAP engine
from pcapkit.toolkit.pypcap import packet2chain as pypcap_packet2chain  # isort: skip
from pcapkit.toolkit.pypcap import packet2dict as pypcap_packet2dict  # isort: skip
from pcapkit.toolkit.pypcap import ipv4_reassembly as pypcap_ipv4_reassembly  # isort: skip
from pcapkit.toolkit.pypcap import ipv6_reassembly as pypcap_ipv6_reassembly  # isort: skip
from pcapkit.toolkit.pypcap import tcp_reassembly as pypcap_tcp_reassembly  # isort: skip
from pcapkit.toolkit.pypcap import tcp_traceflow as pypcap_tcp_traceflow  # isort: skip

# tools for pcap-ct engine
from pcapkit.toolkit.pcap_ct import packet2chain as pcap_ct_packet2chain  # isort: skip
from pcapkit.toolkit.pcap_ct import packet2dict as pcap_ct_packet2dict  # isort: skip
from pcapkit.toolkit.pcap_ct import ipv4_reassembly as pcap_ct_ipv4_reassembly  # isort: skip
from pcapkit.toolkit.pcap_ct import ipv6_reassembly as pcap_ct_ipv6_reassembly  # isort: skip
from pcapkit.toolkit.pcap_ct import tcp_reassembly as pcap_ct_tcp_reassembly  # isort: skip
from pcapkit.toolkit.pcap_ct import tcp_traceflow as pcap_ct_tcp_traceflow  # isort: skip

# tools for PyPCAPFile engine
from pcapkit.toolkit.pypcapfile import ipv4_header as pypcapfile_ipv4_header  # isort: skip
from pcapkit.toolkit.pypcapfile import packet2chain as pypcapfile_packet2chain  # isort: skip
from pcapkit.toolkit.pypcapfile import packet2dict as pypcapfile_packet2dict  # isort: skip
from pcapkit.toolkit.pypcapfile import ipv4_reassembly as pypcapfile_ipv4_reassembly  # isort: skip
from pcapkit.toolkit.pypcapfile import ipv6_reassembly as pypcapfile_ipv6_reassembly  # isort: skip
from pcapkit.toolkit.pypcapfile import tcp_reassembly as pypcapfile_tcp_reassembly  # isort: skip
from pcapkit.toolkit.pypcapfile import tls_reassembly as pypcapfile_tls_reassembly  # isort: skip
from pcapkit.toolkit.pypcapfile import tcp_traceflow as pypcapfile_tcp_traceflow  # isort: skip
from pcapkit.toolkit.pypcapfile import udp_traceflow as pypcapfile_udp_traceflow  # isort: skip
from pcapkit.toolkit.pypcapfile import ip_traceflow as pypcapfile_ip_traceflow  # isort: skip

__all__ = [
    # pcapkit.const
    'const',

    # # pcapkit.vendor
    # 'vendor',

    # pcapkit.corekit
    'EnumRegistry',                                         # Enum Registry
    'Info', 'info_final',                                   # Info Class
    'MultiInfo', 'OrderedMultiInfo',
    'ProtoChain',                                           # ProtoChain
    'VersionInfo',                                          # Version
    'NumberField', 'Int32Field', 'UInt32Field',             # numeric protocol fields
    'Int16Field', 'UInt16Field', 'Int64Field', 'UInt64Field',
    'Int8Field', 'UInt8Field', 'EnumField', 'PortEnumField',
    'BitmapField',
    'BytesField', 'StringField', 'BitField',                # text protocol fields
    'PaddingField',
    'ConditionalField', 'PayloadField', 'SchemaField',      # misc protocol fields
    'RefusableSchemaField',
    'SwitchField', 'ForwardMatchField', 'NoValueField',
    'IPv4AddressField', 'IPv6AddressField',                 # IP address protocol fields
    'IPv4InterfaceField', 'IPv6InterfaceField',
    'ListField', 'OptionField',                             # container protocol fields
    'Extent', 'Covers', 'TrailerBlock',                     # declared extent
    'SeekableReader',                                       # Seekable Reader
    'MultiDict', 'OrderedMultiDict',                        # Multi Dict
    'ModuleDescriptor',                                     # Module Descriptor

    # pcapkit.dumpkit
    'PCAPIO',                                               # PCAP Dumper
    'PCAPNGIO',                                             # PCAP-NG Dumper
    'NotImplementedIO',                                     # Simulated I/O

    # pcapkit.foundation
    'Extractor',                                            # Extraction
    'TraceFlowManager', 'TCP_TraceFlow',                    # Trace Flow
    'UDP_TraceFlow', 'IP_TraceFlow', 'SCTP_TraceFlow',      # Trace Flow

    # pcapkit.foundation.options
    'DumpOptions', 'ReassemblyOptions',                     # Extraction Options
    'TraceFlowOptions', 'StreamOptions',                    # Extraction Options

    # pcapkit.foundation.reassembly
    'ReassemblyManager',                                    # Reassembly Manager
    'IPv4_Reassembly', 'IPv6_Reassembly',                   # IP Reassembly
    'TCP_Reassembly',                                       # TCP Reassembly
    'DTLS_Reassembly',                                      # DTLS Reassembly
    'SCTP_Reassembly',                                      # SCTP Reassembly
    'TLS_Reassembly',                                       # TLS Reassembly
    'UDP_Reassembly',                                       # UDP Reassembly

    # pcapkit.foundation.analysis
    'ip_datagram',                                          # IP Analysis
    'tcp_datagram',                                         # TCP Analysis
    'dtls_handshake',                                       # DTLS Analysis
    'sctp_message',                                         # SCTP Analysis
    'tls_record',                                           # TLS Analysis
    'udp_datagram',                                         # UDP Analysis

    # pcapkit.foundation.registry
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
    'register_extractor_engine',
    'register_dumper',
    'register_extractor_dumper', 'register_traceflow_dumper',
    'register_extractor_reassembly', 'register_engine_reassembly', 'register_extractor_traceflow',
    'register_engine_traceflow',
    'register_reassembly_callback', 'register_traceflow_callback',

    # pcapkit.interface
    'extract', 'reassemble', 'trace',                       # Interface Functions
    'TREE', 'JSON', 'PLIST', 'PCAP', 'PCAP_NG',             # Format Macros
    'JSONL', 'TOML', 'YAML',                                # Format Macros
    'LINK', 'INET', 'TRANS', 'APP', 'RAW',                  # Layer Macros
    'DPKT', 'Scapy', 'PyShark', 'PCAPKit',                  # Engine Macros
    'PyPCAP', 'PCAP_CT', 'PyPCAPFile',                      # Engine Macros

    # pcapkit.protocols
    'LINKTYPE', 'ETHERTYPE', 'TRANSTYPE', 'APPTYPE',        # Protocol Numbers
    'Header', 'Frame',                                      # PCAP Headers
    'PCAPNG',                                               # PCAPNG Format
    'NoPayload',                                            # No Payload
    'Raw',                                                  # Raw Packet
    'ARP', 'C_Tag', 'EAP', 'EAPOL', 'Ethernet', 'FRAD', 'GRE', 'IEEE802_11', 'InARP', 'L2F',
    'L2TP', 'L2TPv2', 'L2TPv3', 'LinuxSLL', 'LinuxSLL1', 'LinuxSLL2', 'LLC', 'Loopback', 'MPLS',
    'Netlink', 'PPP', 'PPPoE', 'Radiotap', 'S_Tag', 'SNAP', 'VLAN',    # Link Layer
    'AH', 'ESP', 'ICMP', 'ICMPv4', 'ICMPv6', 'IGMP', 'IGMPv1', 'IGMPv2', 'IGMPv3',
    'IP', 'IPsec', 'IPv4', 'IPv6', 'IPX',                   # Internet Layer
    'HIP', 'HOPOPT', 'IPv6_Ext', 'IPv6_Frag', 'IPv6_Opts', 'IPv6_Route', 'MH', 'Shim6',
                                                            # IPv6 Extension Header
    'IP_Pseudo',                                            # IP Pseudo-Header
    'DCCP', 'TCP', 'UDP', 'SCTP', 'T2',                     # Transport Layer
    'BGP', 'BGPv1', 'BGPv2', 'BGPv3', 'BGPv4', 'DHCP', 'BOOTP', 'DHCPv4', 'DHCPv6',
                                                            # Application Layer
    'DNS', 'FTP', 'FTP_DATA', 'HTTP', 'HTTPv1', 'HTTPv2', 'IMAP', 'MQTT', 'MQTTv311', 'MQTTv5', 'NNTP',
    'NTP', 'NTPMessage', 'NTPControl', 'OSPF', 'OSPFv1', 'OSPFv2', 'OSPFv3', 'POP3', 'RADIUS',
    'RARP', 'DRARP', 'RIP', 'RIPv1', 'RIPv2', 'RIPng', 'RSVP',
    'SMTP', 'SNMP', 'SNMPv1', 'SNMPv2c', 'SNMPv3', 'SSH', 'SSL', 'SSLv2', 'SSLv3', 'TLS',
    'DTLS', 'STP', 'STPv0', 'RSTP', 'MSTP', 'TALI', 'TALIv1', 'TALIv2', 'RSerPool', 'ASAP', 'ENRP', 'SIMCO', 'DDP',
    'CDP', 'ForCES', 'AP', 'S1AP', 'RUA', 'HNBAP', 'NBAP', 'X2AP', 'SABP', 'RNA', 'M2AP', 'M3AP',
    'XwAP', 'NGAP', 'XnAP', 'F1AP', 'E1AP', 'E2AP',
    'Schema', 'schema',                                     # Protocol Schema
    'Data', 'data',                                         # Protocol Data

    # pcapkit.toolkit
    'ipv4_reassembly', 'ipv6_reassembly', 'tcp_reassembly', 'dtls_reassembly', 'sctp_reassembly',
    'tls_reassembly', 'udp_reassembly', 'tcp_traceflow', 'udp_traceflow', 'ip_traceflow',
    'sctp_traceflow',
    'pcapng_ipv4_reassembly', 'pcapng_ipv6_reassembly', 'pcapng_tcp_reassembly', 'pcapng_dtls_reassembly',
    'pcapng_sctp_reassembly', 'pcapng_tls_reassembly', 'pcapng_udp_reassembly', 'pcapng_tcp_traceflow',
    'pcapng_udp_traceflow', 'pcapng_ip_traceflow', 'pcapng_sctp_traceflow',
    'pcapng_block2frame',                                   # default engine
    'dpkt_ipv6_hdr_len', 'dpkt_packet2chain', 'dpkt_packet2dict',
    'dpkt_ipv4_reassembly', 'dpkt_ipv6_reassembly', 'dpkt_tcp_reassembly', 'dpkt_sctp_reassembly',
    'dpkt_tls_reassembly',
    'dpkt_tcp_traceflow', 'dpkt_udp_traceflow', 'dpkt_ip_traceflow', 'dpkt_sctp_traceflow',
                                                            # DPKT engine
    'pyshark_packet2dict', 'pyshark_tcp_traceflow',         # PyShark engine
    'pyshark_udp_traceflow', 'pyshark_ip_traceflow', 'pyshark_sctp_traceflow',
    'scapy_packet2chain', 'scapy_packet2dict',
    'scapy_ipv4_reassembly', 'scapy_ipv6_reassembly', 'scapy_tcp_reassembly', 'scapy_sctp_reassembly',
    'scapy_tls_reassembly',
    'scapy_tcp_traceflow', 'scapy_udp_traceflow', 'scapy_ip_traceflow', 'scapy_sctp_traceflow',
                                                            # Scapy engine
    'pypcap_packet2chain', 'pypcap_packet2dict',            # PyPCAP engine
    'pypcap_ipv4_reassembly', 'pypcap_ipv6_reassembly', 'pypcap_tcp_reassembly',
    'pypcap_tcp_traceflow',
    'pcap_ct_packet2chain', 'pcap_ct_packet2dict',          # pcap-ct engine
    'pcap_ct_ipv4_reassembly', 'pcap_ct_ipv6_reassembly', 'pcap_ct_tcp_reassembly',
    'pcap_ct_tcp_traceflow',
    'pypcapfile_ipv4_header', 'pypcapfile_packet2chain', 'pypcapfile_packet2dict',
    'pypcapfile_ipv4_reassembly', 'pypcapfile_ipv6_reassembly', 'pypcapfile_tcp_reassembly',
    'pypcapfile_tls_reassembly',
    'pypcapfile_tcp_traceflow', 'pypcapfile_udp_traceflow', 'pypcapfile_ip_traceflow',
                                                            # PyPCAPFile engine

    # pcapkit.utilities -- unlisted: its names stay reachable as attributes, but
    # ``import *`` leaves out generic helpers such as ``warn``, ``reset``,
    # ``configure`` and ``detect``
]
