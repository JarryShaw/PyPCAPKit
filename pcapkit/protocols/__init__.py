# -*- coding: utf-8 -*-
# pylint: disable=unused-import,unused-wildcard-import,fixme
"""Protocol Family
=====================

.. module:: pcapkit.protocols

:mod:`pcapkit.protocols` is a collection of all protocol families,
with detailed implementation and methods.

Each protocol class is imported the first time it is reached rather than with
this package, through :func:`~pcapkit.utilities.importlib.lazy_exports`
(:issue:`2730`).

"""
from typing import TYPE_CHECKING

# Base Class for Protocols
# NOTE: ahead of any protocol module: defining ``Protocol`` imports Raw and
# NoPayload, which import it back, so either imported first is met half-built.
from pcapkit.protocols.protocol import Protocol

# Protocol Data
from pcapkit.protocols import data
from pcapkit.protocols.data import Data

# Protocol Schema
from pcapkit.protocols import schema
from pcapkit.protocols.schema import Schema

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    # Utility Classes for Protocols
    from pcapkit.protocols.misc import *

    # Protocols & Macros
    from pcapkit.protocols.link import *
    from pcapkit.protocols.internet import *
    from pcapkit.protocols.transport import *
    from pcapkit.protocols.application import *

__all__ = [
    # PCAP Headers
    'Header', 'Frame',

    # PCAPNG Format
    'PCAPNG',

    # No Payload
    'NoPayload',

    # Raw Packet
    'Raw',

    # Link Layer
    'ARP', 'C_Tag', 'EAP', 'EAPOL', 'Ethernet', 'FRAD', 'GRE', 'IEEE802_11', 'InARP', 'L2F',
    'L2TP', 'L2TPv2', 'L2TPv3', 'LinuxSLL', 'LinuxSLL1', 'LinuxSLL2', 'LLC', 'Loopback', 'MPLS',
    'Netlink', 'PPP', 'PPPoE', 'Radiotap', 'S_Tag', 'SNAP', 'VLAN',

    # Internet Layer
    'AH', 'ESP', 'ICMP', 'ICMPv4', 'ICMPv6', 'IGMP', 'IGMPv1', 'IGMPv2', 'IGMPv3',
    'IP', 'IPsec', 'IPv4', 'IPv6', 'IPX',

    # IP Pseudo-Header
    'IP_Pseudo',

    # IPv6 Extension Header
    'HIP', 'HOPOPT', 'IPv6_Frag', 'IPv6_Ext', 'IPv6_Opts',
    'IPv6_Route', 'MH', 'Shim6',

    # Transport Layer
    'DCCP', 'TCP', 'UDP', 'SCTP', 'T2',

    # Application Layer
    'AP', 'S1AP', 'RUA', 'HNBAP', 'NBAP', 'X2AP', 'SABP', 'RNA', 'M2AP', 'M3AP',
    'XwAP', 'NGAP', 'XnAP', 'F1AP', 'E1AP', 'E2AP',
    'BGP', 'BGPv1', 'BGPv2', 'BGPv3', 'BGPv4',
    'CDP',
    'DDP',
    'DHCP', 'BOOTP', 'DHCPv4',
    'DHCPv6',
    'DNS',
    'ForCES',
    'FTP', 'FTP_DATA',
    'HTTP', 'HTTPv1', 'HTTPv2',
    'IMAP',
    'MQTT', 'MQTTv311', 'MQTTv5',
    'NNTP',
    'NTP', 'NTPMessage', 'NTPControl',
    'OSPF', 'OSPFv1', 'OSPFv2', 'OSPFv3',
    'POP3',
    'RADIUS',
    'RARP', 'DRARP',
    'RIP', 'RIPv1', 'RIPv2', 'RIPng',
    'RSerPool', 'ASAP', 'ENRP',
    'RSVP',
    'SIMCO',
    'SMTP',
    'SNMP', 'SNMPv1', 'SNMPv2c', 'SNMPv3',
    'SSH',
    'SSL', 'SSLv2', 'SSLv3', 'TLS', 'DTLS',
    'STP', 'STPv0', 'RSTP', 'MSTP',
    'TALI', 'TALIv1', 'TALIv2',

    # Protocol Numbers
    'LINKTYPE', 'ETHERTYPE', 'TRANSTYPE', 'APPTYPE',

    # Protocol Data
    'Data', 'data',

    # Protocol Schema
    'Schema', 'schema',
]

# NOTE: ``Protocol`` is bound above, and named here so that ``dir()`` lists it.
__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'Protocol': ('protocol', 'Protocol'),
}, packages=('misc', 'link', 'internet', 'transport', 'application'))
