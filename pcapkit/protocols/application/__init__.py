# -*- coding: utf-8 -*-
# pylint: disable=unused-import,fixme
"""Application Layer Protocols
=================================

.. module:: pcapkit.protocols.application

:mod:`pcapkit.protocols.application` holds the application layer protocols.

.. versionchanged:: 1.6.0

   Each protocol class, and the base class
   :class:`~pcapkit.protocols.application.application.Application`, is imported on
   first access through :func:`~pcapkit.utilities.importlib.lazy_exports`, not with
   this package (:issue:`2730`).

"""
# TODO: Implements LDAP,
#       ONC:RPC, RTP, SIP,
#       TELNET, XMPP.
#
# NB: The AP family's decoder, ``pycrate``, is an optional dependency imported
#     only when parsing; see pcapkit.protocols.application.ap.protocol. SNMP's
#     is the same; see pcapkit.protocols.application.snmp.protocol.

from typing import TYPE_CHECKING

# Application Layer Protocol Numbers
from pcapkit.const.reg.apptype import AppType as APPTYPE
from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    # Base Class for Application Layer
    from pcapkit.protocols.application.application import Application

    # Application Layer Protocols
    from pcapkit.protocols.application.bgpv1 import BGPv1
    from pcapkit.protocols.application.bgpv2 import BGPv2
    from pcapkit.protocols.application.bgpv3 import BGPv3
    from pcapkit.protocols.application.bgpv4 import BGPv4
    from pcapkit.protocols.application.bootp import BOOTP
    from pcapkit.protocols.application.dhcpv4 import DHCPv4
    from pcapkit.protocols.application.dhcpv6 import DHCPv6
    from pcapkit.protocols.application.dns import DNS
    from pcapkit.protocols.application.ftp import FTP
    from pcapkit.protocols.application.ftp_data import FTP_DATA
    from pcapkit.protocols.application.httpv1 import HTTPv1
    from pcapkit.protocols.application.httpv2 import HTTPv2
    from pcapkit.protocols.application.imap import IMAP
    from pcapkit.protocols.application.mqttv311 import MQTTv311
    from pcapkit.protocols.application.mqttv5 import MQTTv5
    from pcapkit.protocols.application.nntp import NNTP
    from pcapkit.protocols.application.ntp_message import NTPMessage
    from pcapkit.protocols.application.ntp_control import NTPControl
    from pcapkit.protocols.application.ospfv1 import OSPFv1
    from pcapkit.protocols.application.ospfv2 import OSPFv2
    from pcapkit.protocols.application.ospfv3 import OSPFv3
    from pcapkit.protocols.application.pop3 import POP3
    from pcapkit.protocols.application.radius import RADIUS
    from pcapkit.protocols.application.rarp import RARP
    from pcapkit.protocols.application.drarp import DRARP
    from pcapkit.protocols.application.ripv1 import RIPv1
    from pcapkit.protocols.application.ripv2 import RIPv2
    from pcapkit.protocols.application.ripng import RIPng
    from pcapkit.protocols.application.rsvp import RSVP
    from pcapkit.protocols.application.smtp import SMTP
    from pcapkit.protocols.application.snmpv1 import SNMPv1
    from pcapkit.protocols.application.snmpv2c import SNMPv2c
    from pcapkit.protocols.application.snmpv3 import SNMPv3
    from pcapkit.protocols.application.ssh import SSH
    from pcapkit.protocols.application.sslv2 import SSLv2
    from pcapkit.protocols.application.tls import TLS
    from pcapkit.protocols.application.sslv3 import SSLv3
    from pcapkit.protocols.application.dtls import DTLS
    from pcapkit.protocols.application.stpv0 import STPv0
    from pcapkit.protocols.application.rstp import RSTP
    from pcapkit.protocols.application.mstp import MSTP
    from pcapkit.protocols.application.taliv1 import TALIv1
    from pcapkit.protocols.application.taliv2 import TALIv2
    from pcapkit.protocols.application.asap import ASAP
    from pcapkit.protocols.application.enrp import ENRP
    from pcapkit.protocols.application.simco import SIMCO
    from pcapkit.protocols.application.cdp import CDP
    from pcapkit.protocols.application.ddp import DDP
    from pcapkit.protocols.application.forces import ForCES
    from pcapkit.protocols.application.s1ap import S1AP
    from pcapkit.protocols.application.rua import RUA
    from pcapkit.protocols.application.hnbap import HNBAP
    from pcapkit.protocols.application.nbap import NBAP
    from pcapkit.protocols.application.x2ap import X2AP
    from pcapkit.protocols.application.sabp import SABP
    from pcapkit.protocols.application.rna import RNA
    from pcapkit.protocols.application.m2ap import M2AP
    from pcapkit.protocols.application.m3ap import M3AP
    from pcapkit.protocols.application.xwap import XwAP
    from pcapkit.protocols.application.ngap import NGAP
    from pcapkit.protocols.application.xnap import XnAP
    from pcapkit.protocols.application.f1ap import F1AP
    from pcapkit.protocols.application.e1ap import E1AP
    from pcapkit.protocols.application.e2ap import E2AP

    # Base Classes
    from pcapkit.protocols.application.ap import AP
    from pcapkit.protocols.application.bgp import BGP
    from pcapkit.protocols.application.dhcp import DHCP
    from pcapkit.protocols.application.http import HTTP
    from pcapkit.protocols.application.mqtt import MQTT
    from pcapkit.protocols.application.ntp import NTP
    from pcapkit.protocols.application.ospf import OSPF
    from pcapkit.protocols.application.rip import RIP
    from pcapkit.protocols.application.rserpool import RSerPool
    from pcapkit.protocols.application.snmp import SNMP
    from pcapkit.protocols.application.ssl import SSL
    from pcapkit.protocols.application.stp import STP
    from pcapkit.protocols.application.tali import TALI

__all__ = [
    'APPTYPE',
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
]

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'Application': ('application', 'Application'),
    'AP': ('ap', 'AP'),
    'S1AP': ('s1ap', 'S1AP'),
    'RUA': ('rua', 'RUA'),
    'HNBAP': ('hnbap', 'HNBAP'),
    'NBAP': ('nbap', 'NBAP'),
    'X2AP': ('x2ap', 'X2AP'),
    'SABP': ('sabp', 'SABP'),
    'RNA': ('rna', 'RNA'),
    'M2AP': ('m2ap', 'M2AP'),
    'M3AP': ('m3ap', 'M3AP'),
    'XwAP': ('xwap', 'XwAP'),
    'NGAP': ('ngap', 'NGAP'),
    'XnAP': ('xnap', 'XnAP'),
    'F1AP': ('f1ap', 'F1AP'),
    'E1AP': ('e1ap', 'E1AP'),
    'E2AP': ('e2ap', 'E2AP'),
    'BGP': ('bgp', 'BGP'),
    'BGPv1': ('bgpv1', 'BGPv1'),
    'BGPv2': ('bgpv2', 'BGPv2'),
    'BGPv3': ('bgpv3', 'BGPv3'),
    'BGPv4': ('bgpv4', 'BGPv4'),
    'CDP': ('cdp', 'CDP'),
    'DDP': ('ddp', 'DDP'),
    'DHCP': ('dhcp', 'DHCP'),
    'BOOTP': ('bootp', 'BOOTP'),
    'DHCPv4': ('dhcpv4', 'DHCPv4'),
    'DHCPv6': ('dhcpv6', 'DHCPv6'),
    'DNS': ('dns', 'DNS'),
    'ForCES': ('forces', 'ForCES'),
    'FTP': ('ftp', 'FTP'),
    'FTP_DATA': ('ftp_data', 'FTP_DATA'),
    'HTTP': ('http', 'HTTP'),
    'HTTPv1': ('httpv1', 'HTTPv1'),
    'HTTPv2': ('httpv2', 'HTTPv2'),
    'IMAP': ('imap', 'IMAP'),
    'MQTT': ('mqtt', 'MQTT'),
    'MQTTv311': ('mqttv311', 'MQTTv311'),
    'MQTTv5': ('mqttv5', 'MQTTv5'),
    'NNTP': ('nntp', 'NNTP'),
    'NTP': ('ntp', 'NTP'),
    'NTPMessage': ('ntp_message', 'NTPMessage'),
    'NTPControl': ('ntp_control', 'NTPControl'),
    'OSPF': ('ospf', 'OSPF'),
    'OSPFv1': ('ospfv1', 'OSPFv1'),
    'OSPFv2': ('ospfv2', 'OSPFv2'),
    'OSPFv3': ('ospfv3', 'OSPFv3'),
    'POP3': ('pop3', 'POP3'),
    'RADIUS': ('radius', 'RADIUS'),
    'RARP': ('rarp', 'RARP'),
    'DRARP': ('drarp', 'DRARP'),
    'RIP': ('rip', 'RIP'),
    'RIPv1': ('ripv1', 'RIPv1'),
    'RIPv2': ('ripv2', 'RIPv2'),
    'RIPng': ('ripng', 'RIPng'),
    'RSerPool': ('rserpool', 'RSerPool'),
    'ASAP': ('asap', 'ASAP'),
    'ENRP': ('enrp', 'ENRP'),
    'RSVP': ('rsvp', 'RSVP'),
    'SIMCO': ('simco', 'SIMCO'),
    'SMTP': ('smtp', 'SMTP'),
    'SNMP': ('snmp', 'SNMP'),
    'SNMPv1': ('snmpv1', 'SNMPv1'),
    'SNMPv2c': ('snmpv2c', 'SNMPv2c'),
    'SNMPv3': ('snmpv3', 'SNMPv3'),
    'SSH': ('ssh', 'SSH'),
    'SSL': ('ssl', 'SSL'),
    'SSLv2': ('sslv2', 'SSLv2'),
    'SSLv3': ('sslv3', 'SSLv3'),
    'TLS': ('tls', 'TLS'),
    'DTLS': ('dtls', 'DTLS'),
    'STP': ('stp', 'STP'),
    'STPv0': ('stpv0', 'STPv0'),
    'RSTP': ('rstp', 'RSTP'),
    'MSTP': ('mstp', 'MSTP'),
    'TALI': ('tali', 'TALI'),
    'TALIv1': ('taliv1', 'TALIv1'),
    'TALIv2': ('taliv2', 'TALIv2'),
})
