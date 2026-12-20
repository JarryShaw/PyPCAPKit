# -*- coding: utf-8 -*-
"""A protocol's ``index_member()`` is its LinkType, EtherType, TransType or AppType member (#2627).

The owner ruled on #2627 that a protocol's index is its member of one of those
registries wherever one names it, ahead of any other registry's code such as an
ARPHRD type, bar the classes in :data:`EXCEPTIONS`. ``index_member()`` returns
that member, AppType's included, and ``__index__`` returns it as a plain
:class:`int`, an AppType member's port, since Python deprecates an ``__index__``
returning a subclass of :class:`int` (#3588). :data:`EXPECTED` derives each
class's member from the registry and the number it assigns, never from either
method, and the tests hold every protocol class to the rule in both directions: a
class in the table returns that member, and a class returning a member of one of
those registries is in the table. A class in neither table has no member: its
``index_member()`` returns :data:`None` or raises, and its ``__index__`` raises.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import importlib
import importlib.util
import inspect
import operator
import pkgutil
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every protocol class, under its index.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

LINKTYPE = 'pcapkit.const.reg.linktype.LinkType'
ETHERTYPE = 'pcapkit.const.reg.ethertype.EtherType'
TRANSTYPE = 'pcapkit.const.reg.transtype.TransType'
APP_TCP = 'pcapkit.const.reg.apptype.tcp.TCP'
APP_UDP = 'pcapkit.const.reg.apptype.udp.UDP'
APP_SCTP = 'pcapkit.const.reg.apptype.sctp.SCTP'
ARPHRD = 'pcapkit.const.linux.arphrd.ARPHRD'
LSAP = 'pcapkit.const.llc.lsap.LSAP'
PACKETTYPE = 'pcapkit.const.eapol.packet_type.PacketType'
PPP_PROTOCOL = 'pcapkit.const.ppp.protocol.Protocol'

#: The AppType registries, whose member a class's index gives as its port.
APPTYPES = (APP_TCP, APP_UDP, APP_SCTP)

#: Every protocol class one of those registries names, as ``class: (registry,
#: number)``: tcpdump.org's LINKTYPE value, IEEE's EtherType, IANA's protocol
#: number, or the IANA port the class is bound at.
EXPECTED = {
    'pcapkit.protocols.application.asap.protocol.ASAP': (APP_SCTP, 3863),
    'pcapkit.protocols.application.bgp.protocol.BGP': (APP_TCP, 179),
    'pcapkit.protocols.application.bgpv1.protocol.BGPv1': (APP_TCP, 179),
    'pcapkit.protocols.application.bgpv2.protocol.BGPv2': (APP_TCP, 179),
    'pcapkit.protocols.application.bgpv3.protocol.BGPv3': (APP_TCP, 179),
    'pcapkit.protocols.application.bgpv4.protocol.BGPv4': (APP_TCP, 179),
    'pcapkit.protocols.application.bootp.protocol.BOOTP': (APP_UDP, 67),
    'pcapkit.protocols.application.dhcp.protocol.DHCP': (APP_UDP, 67),
    'pcapkit.protocols.application.dhcpv4.protocol.DHCPv4': (APP_UDP, 67),
    'pcapkit.protocols.application.dhcpv6.protocol.DHCPv6': (APP_UDP, 546),
    'pcapkit.protocols.application.dns.protocol.DNS': (APP_UDP, 53),
    'pcapkit.protocols.application.drarp.protocol.DRARP': (ETHERTYPE, 0x8035),
    'pcapkit.protocols.application.dtls.protocol.DTLS': (APP_UDP, 5684),
    'pcapkit.protocols.application.e1ap.protocol.E1AP': (APP_SCTP, 38462),
    'pcapkit.protocols.application.enrp.protocol.ENRP': (APP_SCTP, 9901),
    'pcapkit.protocols.application.f1ap.protocol.F1AP': (APP_SCTP, 38472),
    'pcapkit.protocols.application.forces.protocol.ForCES': (APP_SCTP, 6704),
    'pcapkit.protocols.application.ftp.protocol.FTP': (APP_TCP, 21),
    'pcapkit.protocols.application.ftp_data.protocol.FTP_DATA': (APP_TCP, 20),
    'pcapkit.protocols.application.hnbap.protocol.HNBAP': (APP_SCTP, 29169),
    'pcapkit.protocols.application.http.protocol.HTTP': (APP_TCP, 80),
    'pcapkit.protocols.application.httpv1.protocol.HTTPv1': (APP_TCP, 80),
    'pcapkit.protocols.application.httpv2.protocol.HTTPv2': (APP_TCP, 80),
    'pcapkit.protocols.application.imap.protocol.IMAP': (APP_TCP, 143),
    'pcapkit.protocols.application.m2ap.protocol.M2AP': (APP_SCTP, 36443),
    'pcapkit.protocols.application.m3ap.protocol.M3AP': (APP_SCTP, 36444),
    'pcapkit.protocols.application.mqtt.protocol.MQTT': (APP_TCP, 1883),
    'pcapkit.protocols.application.mqttv311.protocol.MQTTv311': (APP_TCP, 1883),
    'pcapkit.protocols.application.mqttv5.protocol.MQTTv5': (APP_TCP, 1883),
    'pcapkit.protocols.application.ngap.protocol.NGAP': (APP_SCTP, 38412),
    'pcapkit.protocols.application.nntp.protocol.NNTP': (APP_TCP, 119),
    'pcapkit.protocols.application.ntp.protocol.NTP': (APP_UDP, 123),
    'pcapkit.protocols.application.ntp_control.protocol.NTPControl': (APP_UDP, 123),
    'pcapkit.protocols.application.ntp_message.protocol.NTPMessage': (APP_UDP, 123),
    'pcapkit.protocols.application.ospf.protocol.OSPF': (TRANSTYPE, 89),
    'pcapkit.protocols.application.ospfv1.protocol.OSPFv1': (TRANSTYPE, 89),
    'pcapkit.protocols.application.ospfv2.protocol.OSPFv2': (TRANSTYPE, 89),
    'pcapkit.protocols.application.ospfv3.protocol.OSPFv3': (TRANSTYPE, 89),
    'pcapkit.protocols.application.pop3.protocol.POP3': (APP_TCP, 110),
    'pcapkit.protocols.application.radius.protocol.RADIUS': (APP_UDP, 1812),
    'pcapkit.protocols.application.rarp.protocol.RARP': (ETHERTYPE, 0x8035),
    'pcapkit.protocols.application.rip.protocol.RIP': (APP_UDP, 520),
    'pcapkit.protocols.application.ripng.protocol.RIPng': (APP_UDP, 521),
    'pcapkit.protocols.application.ripv1.protocol.RIPv1': (APP_UDP, 520),
    'pcapkit.protocols.application.ripv2.protocol.RIPv2': (APP_UDP, 520),
    'pcapkit.protocols.application.rna.protocol.RNA': (APP_SCTP, 25471),
    'pcapkit.protocols.application.rsvp.protocol.RSVP': (TRANSTYPE, 46),
    'pcapkit.protocols.application.rua.protocol.RUA': (APP_SCTP, 29169),
    'pcapkit.protocols.application.s1ap.protocol.S1AP': (APP_SCTP, 36412),
    'pcapkit.protocols.application.sabp.protocol.SABP': (APP_TCP, 3452),
    'pcapkit.protocols.application.simco.protocol.SIMCO': (APP_SCTP, 7626),
    'pcapkit.protocols.application.smtp.protocol.SMTP': (APP_TCP, 25),
    'pcapkit.protocols.application.snmp.protocol.SNMP': (APP_UDP, 161),
    'pcapkit.protocols.application.snmpv1.protocol.SNMPv1': (APP_UDP, 161),
    'pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c': (APP_UDP, 161),
    'pcapkit.protocols.application.snmpv3.protocol.SNMPv3': (APP_UDP, 161),
    'pcapkit.protocols.application.ssh.protocol.SSH': (APP_TCP, 22),
    'pcapkit.protocols.application.sslv3.protocol.SSLv3': (APP_TCP, 443),
    'pcapkit.protocols.application.tls.protocol.TLS': (APP_TCP, 443),
    'pcapkit.protocols.application.x2ap.protocol.X2AP': (APP_SCTP, 36422),
    'pcapkit.protocols.application.xnap.protocol.XnAP': (APP_SCTP, 38422),
    'pcapkit.protocols.application.xwap.protocol.XwAP': (APP_SCTP, 36462),
    'pcapkit.protocols.internet.ah.protocol.AH': (TRANSTYPE, 51),
    'pcapkit.protocols.internet.esp.protocol.ESP': (TRANSTYPE, 50),
    'pcapkit.protocols.internet.hip.protocol.HIP': (TRANSTYPE, 139),
    'pcapkit.protocols.internet.hopopt.protocol.HOPOPT': (TRANSTYPE, 0),
    'pcapkit.protocols.internet.icmpv4.protocol.ICMPv4': (TRANSTYPE, 1),
    'pcapkit.protocols.internet.icmpv6.protocol.ICMPv6': (TRANSTYPE, 58),
    'pcapkit.protocols.internet.igmp.protocol.IGMP': (TRANSTYPE, 2),
    'pcapkit.protocols.internet.igmpv1.protocol.IGMPv1': (TRANSTYPE, 2),
    'pcapkit.protocols.internet.igmpv2.protocol.IGMPv2': (TRANSTYPE, 2),
    'pcapkit.protocols.internet.igmpv3.protocol.IGMPv3': (TRANSTYPE, 2),
    'pcapkit.protocols.internet.ipv4.protocol.IPv4': (TRANSTYPE, 4),
    'pcapkit.protocols.internet.ipv6.protocol.IPv6': (TRANSTYPE, 41),
    'pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag': (TRANSTYPE, 44),
    'pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts': (TRANSTYPE, 60),
    'pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route': (TRANSTYPE, 43),
    'pcapkit.protocols.internet.ipx.protocol.IPX': (TRANSTYPE, 111),
    'pcapkit.protocols.internet.mh.protocol.MH': (TRANSTYPE, 135),
    'pcapkit.protocols.internet.shim6.protocol.Shim6': (TRANSTYPE, 140),
    'pcapkit.protocols.link.arp.protocol.ARP': (ETHERTYPE, 0x0806),
    'pcapkit.protocols.link.c_tag.protocol.C_Tag': (ETHERTYPE, 0x8100),
    'pcapkit.protocols.link.eapol.protocol.EAPOL': (ETHERTYPE, 0x888E),
    'pcapkit.protocols.link.ethernet.protocol.Ethernet': (LINKTYPE, 1),
    'pcapkit.protocols.link.frad.protocol.FRAD': (LINKTYPE, 107),
    'pcapkit.protocols.link.gre.protocol.GRE': (TRANSTYPE, 47),
    'pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11': (LINKTYPE, 105),
    'pcapkit.protocols.link.inarp.protocol.InARP': (ETHERTYPE, 0x0806),
    'pcapkit.protocols.link.l2f.protocol.L2F': (APP_UDP, 1701),
    'pcapkit.protocols.link.l2tp.protocol.L2TP': (APP_UDP, 1701),
    'pcapkit.protocols.link.l2tpv2.protocol.L2TPv2': (APP_UDP, 1701),
    'pcapkit.protocols.link.l2tpv3.protocol.L2TPv3': (TRANSTYPE, 115),
    'pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1': (LINKTYPE, 113),
    'pcapkit.protocols.link.linux_sll2.protocol.LinuxSLL2': (LINKTYPE, 276),
    'pcapkit.protocols.link.llc.protocol.LLC': (LINKTYPE, 100),
    'pcapkit.protocols.link.loopback.protocol.Loopback': (LINKTYPE, 0),
    'pcapkit.protocols.link.mpls.protocol.MPLS': (ETHERTYPE, 0x8847),
    'pcapkit.protocols.link.ppp.protocol.PPP': (LINKTYPE, 9),
    'pcapkit.protocols.link.pppoe.protocol.PPPoE': (LINKTYPE, 51),
    'pcapkit.protocols.link.radiotap.protocol.Radiotap': (LINKTYPE, 127),
    'pcapkit.protocols.link.s_tag.protocol.S_Tag': (ETHERTYPE, 0x88A8),
    'pcapkit.protocols.transport.dccp.protocol.DCCP': (TRANSTYPE, 33),
    'pcapkit.protocols.transport.sctp.protocol.SCTP': (TRANSTYPE, 132),
    'pcapkit.protocols.transport.tcp.protocol.TCP': (TRANSTYPE, 6),
    'pcapkit.protocols.transport.udp.protocol.UDP': (TRANSTYPE, 17),
}

#: Classes that keep another registry's code, in the same form. Netlink keeps
#: ARPHRD_NETLINK, as LINKTYPE_NETLINK (253) names the SLL-framed form (#2627).
#: SNAP keeps its LSAP, as none of the four registries names it (#2936), and so does
#: the STP family, at LSAP 0x42 (#3115). EAP keeps its EAPOL Packet Type, for the
#: same reason (#2974), and T2 and CDP their PPP protocol numbers (#3546).
EXCEPTIONS = {
    'pcapkit.protocols.application.cdp.protocol.CDP': (PPP_PROTOCOL, 0x0207),
    'pcapkit.protocols.application.mstp.protocol.MSTP': (LSAP, 0x42),
    'pcapkit.protocols.application.rstp.protocol.RSTP': (LSAP, 0x42),
    'pcapkit.protocols.application.stp.protocol.STP': (LSAP, 0x42),
    'pcapkit.protocols.application.stpv0.protocol.STPv0': (LSAP, 0x42),
    'pcapkit.protocols.link.eap.protocol.EAP': (PACKETTYPE, 0x00),
    'pcapkit.protocols.link.netlink.protocol.Netlink': (ARPHRD, 824),
    'pcapkit.protocols.link.snap.protocol.SNAP': (LSAP, 0xAA),
    'pcapkit.protocols.transport.t2.protocol.T2': (PPP_PROTOCOL, 0x00C1),
}


def _load(path: 'str') -> 'Any':
    """The object a dotted ``module.Name`` path names."""
    module, _, name = path.rpartition('.')
    return getattr(importlib.import_module(module), name)


def _expected(path: 'str') -> 'Any':
    """The registry member :data:`EXPECTED` names for the class at ``path``."""
    registry, number = EXPECTED[path]
    return _load(registry).get(number)


def _protocols() -> 'list[type]':
    """Every :class:`~pcapkit.protocols.protocol.ProtocolBase` descendant, sorted."""
    import pcapkit.protocols as protopkg
    from pcapkit.protocols.protocol import ProtocolBase

    # Import every protocol module, or ``__subclasses__`` sees only whatever this
    # process happened to touch first.
    for info in pkgutil.walk_packages(protopkg.__path__, prefix='pcapkit.protocols.'):
        importlib.import_module(info.name)

    found = set()  # type: set[type]
    stack = [ProtocolBase]  # type: list[type]
    while stack:
        for sub in stack.pop().__subclasses__():
            if sub not in found:
                found.add(sub)
                stack.append(sub)
    return sorted(found, key=lambda cls: (cls.__module__, cls.__qualname__))


def _index(cls: 'Any') -> 'Any':
    """``cls.__index__()``, or the exception it raises."""
    try:
        return cls.__index__()
    except Exception as exc:  # pylint: disable=broad-except
        return exc


def _member(cls: 'Any') -> 'Any':
    """``cls.index_member()``, or the exception it raises."""
    try:
        return cls.index_member()
    except Exception as exc:  # pylint: disable=broad-except
        return exc


def _instances() -> 'dict[str, Any]':
    """An instance of each AppType-valued class in :data:`EXPECTED`, by its path."""
    from pcapkit.const.http.frame import Frame
    from pcapkit.protocols.application.asap.protocol import ASAP
    from pcapkit.protocols.application.bgp.protocol import BGP
    from pcapkit.protocols.application.bgpv1.protocol import BGPv1
    from pcapkit.protocols.application.bgpv2.protocol import BGPv2
    from pcapkit.protocols.application.bgpv3.protocol import BGPv3
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    from pcapkit.protocols.application.bootp.protocol import BOOTP
    from pcapkit.protocols.application.dhcp.protocol import DHCP
    from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
    from pcapkit.protocols.application.dns.protocol import DNS
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.e1ap.protocol import E1AP
    from pcapkit.protocols.application.enrp.protocol import ENRP
    from pcapkit.protocols.application.f1ap.protocol import F1AP
    from pcapkit.protocols.application.forces.protocol import ForCES
    from pcapkit.protocols.application.ftp.protocol import FTP
    from pcapkit.protocols.application.ftp_data.protocol import FTP_DATA
    from pcapkit.protocols.application.hnbap.protocol import HNBAP
    from pcapkit.protocols.application.http.protocol import HTTP
    from pcapkit.protocols.application.httpv1.protocol import HTTPv1
    from pcapkit.protocols.application.httpv2.protocol import HTTPv2
    from pcapkit.protocols.application.imap.protocol import IMAP
    from pcapkit.protocols.application.m2ap.protocol import M2AP
    from pcapkit.protocols.application.m3ap.protocol import M3AP
    from pcapkit.protocols.application.mqtt.protocol import MQTT
    from pcapkit.protocols.application.mqttv311.protocol import MQTTv311
    from pcapkit.protocols.application.mqttv5.protocol import MQTTv5
    from pcapkit.protocols.application.ngap.protocol import NGAP
    from pcapkit.protocols.application.nntp.protocol import NNTP
    from pcapkit.protocols.application.ntp.protocol import NTP
    from pcapkit.protocols.application.ntp_control.protocol import NTPControl
    from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
    from pcapkit.protocols.application.pop3.protocol import POP3
    from pcapkit.protocols.application.radius.protocol import RADIUS
    from pcapkit.protocols.application.rip.protocol import RIP
    from pcapkit.protocols.application.ripng.protocol import RIPng
    from pcapkit.protocols.application.ripv1.protocol import RIPv1
    from pcapkit.protocols.application.ripv2.protocol import RIPv2
    from pcapkit.protocols.application.rna.protocol import RNA
    from pcapkit.protocols.application.rua.protocol import RUA
    from pcapkit.protocols.application.s1ap.protocol import S1AP
    from pcapkit.protocols.application.sabp.protocol import SABP
    from pcapkit.protocols.application.simco.protocol import SIMCO
    from pcapkit.protocols.application.smtp.protocol import SMTP
    from pcapkit.protocols.application.snmpv1.protocol import SNMPv1
    from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c
    from pcapkit.protocols.application.snmpv3.protocol import SNMPv3
    from pcapkit.protocols.application.ssh.protocol import SSH
    from pcapkit.protocols.application.sslv3.protocol import SSLv3
    from pcapkit.protocols.application.tls.protocol import TLS
    from pcapkit.protocols.application.x2ap.protocol import X2AP
    from pcapkit.protocols.application.xnap.protocol import XnAP
    from pcapkit.protocols.application.xwap.protocol import XwAP
    from pcapkit.protocols.link.l2f.protocol import L2F
    from pcapkit.protocols.link.l2tp.protocol import L2TP
    from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2

    # a ChangeCipherSpec record of each, under legacy version 0x0303, 0x0300 and 0xFEFD
    tls, sslv3 = b'\x14\x03\x03\x00\x01\x01', b'\x14\x03\x00\x00\x01\x01'
    dtls = b'\x14\xfe\xfd\x00\x00' + (1).to_bytes(6, 'big') + b'\x00\x01\x01'

    # a SIMCO session establishment request, of the protocol version attribute it must hold
    simco = bytes.fromhex('0101' '0008' '00000001' '0001' '0004' '03000000')

    # a DHCPDISCOVER carrying its DHCP Message Type option alone
    discover = DHCPv4.from_fields(options=({'code': 53, 'data': {'type': 1}},))

    return {
        'pcapkit.protocols.application.asap.protocol.ASAP': ASAP.from_fields(type=8),
        'pcapkit.protocols.application.bgp.protocol.BGP': BGP(BGPv4.from_fields().data),
        'pcapkit.protocols.application.bgpv1.protocol.BGPv1': BGPv1.from_fields(),
        'pcapkit.protocols.application.bgpv2.protocol.BGPv2': BGPv2.from_fields(),
        'pcapkit.protocols.application.bgpv3.protocol.BGPv3': BGPv3.from_fields(),
        'pcapkit.protocols.application.bgpv4.protocol.BGPv4': BGPv4.from_fields(),
        'pcapkit.protocols.application.bootp.protocol.BOOTP': BOOTP.from_fields(),
        'pcapkit.protocols.application.dhcp.protocol.DHCP': DHCP(discover.data),
        'pcapkit.protocols.application.dhcpv4.protocol.DHCPv4': discover,
        'pcapkit.protocols.application.dhcpv6.protocol.DHCPv6': DHCPv6.from_fields(),
        'pcapkit.protocols.application.dns.protocol.DNS': DNS.from_fields(id=1),
        'pcapkit.protocols.application.dtls.protocol.DTLS': DTLS(dtls),
        'pcapkit.protocols.application.enrp.protocol.ENRP': ENRP.from_fields(type=5, sender=1),
        'pcapkit.protocols.application.forces.protocol.ForCES': ForCES.from_fields(type=0x0F, source=0x40000001, destination=2),
        'pcapkit.protocols.application.ftp.protocol.FTP': FTP(b'USER anonymous\r\n'),
        'pcapkit.protocols.application.ftp_data.protocol.FTP_DATA': FTP_DATA(b'abc'),
        'pcapkit.protocols.application.http.protocol.HTTP': HTTP(b'GET / HTTP/1.1\r\n\r\n'),
        'pcapkit.protocols.application.httpv1.protocol.HTTPv1': HTTPv1.from_fields(method='GET', uri='/',
                                                              http_version='1.1'),
        'pcapkit.protocols.application.httpv2.protocol.HTTPv2': HTTPv2.from_fields(type=Frame.DATA, sid=1,
                                                              frame={'data': b'x'}),
        'pcapkit.protocols.application.imap.protocol.IMAP': IMAP(b'a001 CAPABILITY\r\n'),
        # a PINGREQ of each, which names no version, and a CONNECT the base reads as MQTT 3.1.1
        'pcapkit.protocols.application.mqtt.protocol.MQTT': MQTT(bytes.fromhex('100c00044d5154540402003c0000')),
        'pcapkit.protocols.application.mqttv311.protocol.MQTTv311': MQTTv311(b'\xc0\x00'),
        'pcapkit.protocols.application.mqttv5.protocol.MQTTv5': MQTTv5(b'\xc0\x00'),
        'pcapkit.protocols.application.nntp.protocol.NNTP': NNTP(b'CAPABILITIES\r\n'),
        'pcapkit.protocols.application.ntp.protocol.NTP': NTP(NTPMessage.from_fields().data),
        'pcapkit.protocols.application.ntp_control.protocol.NTPControl': NTPControl.from_fields(),
        'pcapkit.protocols.application.ntp_message.protocol.NTPMessage': NTPMessage.from_fields(),
        'pcapkit.protocols.application.pop3.protocol.POP3': POP3(b'QUIT\r\n'),
        'pcapkit.protocols.application.radius.protocol.RADIUS': RADIUS.from_fields(),
        # a Request of no entries of each, which the base reads as RIPv1
        'pcapkit.protocols.application.rip.protocol.RIP': RIP(RIPv1.from_fields().data),
        'pcapkit.protocols.application.ripng.protocol.RIPng': RIPng.from_fields(),
        'pcapkit.protocols.application.ripv1.protocol.RIPv1': RIPv1.from_fields(),
        'pcapkit.protocols.application.ripv2.protocol.RIPv2': RIPv2.from_fields(),
        'pcapkit.protocols.application.simco.protocol.SIMCO': SIMCO(simco, len(simco)),
        'pcapkit.protocols.application.smtp.protocol.SMTP': SMTP(b'QUIT\r\n'),
        # an unparsed member of each, since decoding SNMP needs the optional pycrate
        'pcapkit.protocols.application.snmp.protocol.SNMP': object.__new__(SNMPv1),
        'pcapkit.protocols.application.snmpv1.protocol.SNMPv1': object.__new__(SNMPv1),
        'pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c': object.__new__(SNMPv2c),
        'pcapkit.protocols.application.snmpv3.protocol.SNMPv3': object.__new__(SNMPv3),
        'pcapkit.protocols.application.ssh.protocol.SSH': SSH(b'SSH-2.0-pcapkit\r\n'),
        'pcapkit.protocols.application.sslv3.protocol.SSLv3': SSLv3(sslv3),
        'pcapkit.protocols.application.tls.protocol.TLS': TLS(tls),
        'pcapkit.protocols.link.l2f.protocol.L2F': L2F.from_fields(),
        'pcapkit.protocols.link.l2tp.protocol.L2TP': L2TP(L2TPv2.from_fields().data),
        'pcapkit.protocols.link.l2tpv2.protocol.L2TPv2': L2TPv2.from_fields(version=2, tunnel_id=1, session_id=2),
        # an unparsed member of the AP family each, since decoding it needs the optional pycrate
        **{f'{cls.__module__}.{cls.__qualname__}': object.__new__(cls)
           for cls in (E1AP, F1AP, HNBAP, M2AP, M3AP, NGAP, RNA, RUA, S1AP, SABP, X2AP, XnAP, XwAP)},
    }


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolIndexRegistryTests(unittest.TestCase):
    """Every protocol class's index is its own standard registry value."""

    def setUp(self) -> None:
        # Walks every ProtocolBase subclass, and on a shared import a test protocol another
        # class built stays one, held by pcapkit.protocols.protocol._DECLARED_KEYWORDS.
        reimport_once_per_class(self, restore=True)

    def _standard(self) -> 'tuple[type, ...]':
        from pcapkit.const.reg.apptype import AppType
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType

        return (LinkType, EtherType, TransType, AppType)

    def test_each_class_returns_the_value_its_registry_assigns(self) -> None:
        for path, (_, number) in EXPECTED.items():
            with self.subTest(protocol=path):
                member = _expected(path)
                self.assertEqual(int(member), number)
                self.assertIs(_member(_load(path)), member)
                self.assertIs(type(_index(_load(path))), int)
                self.assertEqual(_index(_load(path)), number)

    def test_each_exception_returns_its_own_registrys_member(self) -> None:
        for path, (registry, number) in EXCEPTIONS.items():
            with self.subTest(protocol=path):
                member = _load(registry).get(number)
                self.assertEqual(int(member), number)
                self.assertIs(_member(_load(path)), member)
                self.assertIs(type(_index(_load(path))), int)
                self.assertEqual(_index(_load(path)), number)

    def test_operator_index_of_an_instance_warns_nothing(self) -> None:
        """``int()`` and ``operator.index()`` read an exact :class:`int` off an
        instance of each class, so Python warns no :exc:`DeprecationWarning`, as it
        does for an ``__index__`` returning a subclass of :class:`int` (#3588).
        """
        for path, (_, number) in {**EXPECTED, **EXCEPTIONS}.items():
            cls = _load(path)
            if inspect.isabstract(cls):
                continue  # a family base, whose members inherit its index
            with self.subTest(protocol=path):
                # unparsed, since ``__index__`` is a class method and reads no field
                instance = object.__new__(cls)
                with warnings.catch_warnings():
                    warnings.simplefilter('error', DeprecationWarning)
                    self.assertEqual(operator.index(instance), number)
                    self.assertEqual(int(instance), number)

    def test_int_and_operator_index_give_an_apptype_valued_instances_port(self) -> None:
        instances = _instances()
        self.assertEqual(sorted(instances),
                         sorted(path for path, (registry, _) in EXPECTED.items()
                                if registry in APPTYPES))
        for path, instance in instances.items():
            with self.subTest(protocol=path):
                self.assertIsInstance(instance, _load(path))
                self.assertEqual(int(instance), EXPECTED[path][1])
                self.assertEqual(operator.index(instance), EXPECTED[path][1])

    def test_every_class_returning_a_standard_value_is_in_the_table(self) -> None:
        standard = self._standard()
        stray = [f'{cls.__module__}.{cls.__qualname__}' for cls in _protocols()
                 if isinstance(_member(cls), standard)
                 and f'{cls.__module__}.{cls.__qualname__}' not in EXPECTED]
        self.assertEqual(stray, [])

    def test_no_class_returns_another_registrys_code(self) -> None:
        """Outside both tables a member is :data:`None` or raises, never an
        ARPHRD type, NLPID or other secondary code, and the index raises.
        """
        standard = self._standard()
        outside = [cls for cls in _protocols()
                   if f'{cls.__module__}.{cls.__qualname__}' not in {**EXPECTED, **EXCEPTIONS}]
        other = {f'{cls.__module__}.{cls.__qualname__}': repr(value) for cls in outside
                 for value in (_member(cls),)
                 if not (value is None or isinstance(value, (Exception,) + standard))}
        self.assertEqual(other, {})
        valued = {f'{cls.__module__}.{cls.__qualname__}': repr(value) for cls in outside
                  for value in (_index(cls),) if not isinstance(value, Exception)}
        self.assertEqual(valued, {})

    def test_a_member_sharing_its_bases_value_inherits_it(self) -> None:
        """A family member whose value is its base's defines no ``index_member()``."""
        for path, value in EXPECTED.items():
            cls = _load(path)
            for base in cls.__mro__[1:]:
                name = f'{base.__module__}.{base.__qualname__}'
                if EXPECTED.get(name) == value:
                    with self.subTest(protocol=path, base=name):
                        self.assertNotIn('index_member', vars(cls))
                    break

    def test_index_is_defined_once(self) -> None:
        """Every class inherits the base's ``__index__``, bar the PCAP frame and the
        PCAP-NG block, whose instance gives its own number (#3588).
        """
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.protocol import ProtocolBase

        protocols = _protocols()
        own = [f'{cls.__module__}.{cls.__qualname__}' for cls in protocols
               if '__index__' in vars(cls) and cls not in (Frame, PCAPNG)]
        self.assertEqual(own, [])
        self.assertIn('__index__', vars(ProtocolBase))
        # the walk reaches every class of both tables, the NTP family among them
        walked = {f'{cls.__module__}.{cls.__qualname__}' for cls in protocols}
        self.assertEqual(sorted(set(EXPECTED) - walked), [])
        self.assertEqual(sorted(set(EXCEPTIONS) - walked), [])


if __name__ == '__main__':
    unittest.main()
