# -*- coding: utf-8 -*-
"""The ``udp`` family: ``UDP.__proto__``, keyed by port (#496); and ``udp-dstport``:
``UDP.__dstport__``, keyed by destination port (#3763).

A family module of :file:`examples/generators/dispatch.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/dispatch.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: The DTLS equivalent of the TLS record the ``tcp`` family probes port 443
#: with: ``application_data``, legacy version 0xFEFD, epoch 0, sequence number
#: 1, zero-length fragment.
_DTLS_RECORD = b'\x17\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00'

#: The DNS query the ``tcp`` family probes port 53 with, without its length field.
_DNS_MESSAGE = bytes.fromhex('0001 0100 0001 0000 0000 0000' '00 0001 0001')

#: A DHCPDISCOVER carrying only its DHCP Message Type option: the fixed header
#: of an Ethernet client, the magic cookie, option 53 of 1, and End.
_DHCP_MESSAGE = (bytes.fromhex('01010600') + bytes(24) + bytes.fromhex('020000000001') + bytes(202)
                 + bytes.fromhex('63825363' '350101' 'ff'))

#: A DHCPv6 Solicit carrying a Client Identifier option, a DUID-LL of an
#: Ethernet address, and an Elapsed Time of zero.
_DHCPV6_SOLICIT = bytes.fromhex('01' '00a1b2' '0001000a' '00030001' '001122334455' '00080002' '0000')

#: An L2TPv2 data message with every optional field absent, matching
#: :func:`tests.protocols.test_dispatch_bindings_unit.l2tp_data`.
_L2TP_DATA = struct.pack('!HHH', 0x0002, 0x1234, 0x5678) + b'\xff\x03\x00\x21PPP'

#: An NTPv4 client request: Mode 3, Poll 6, Precision -20, and a Transmit
#: Timestamp.
_NTP_REQUEST = bytes.fromhex('230006ec') + bytes(36) + bytes.fromhex('e7a1b2c3' '00000000')

#: An SNMPv1 GetRequest-PDU of community ``public`` for sysDescr.0, and a Trap-PDU
#: of coldStart from 192.0.2.1, enterprise net-snmp, with no variable bindings (RFC 1157,
#: section 4.1).
_SNMP_GET = bytes.fromhex('3026' '020100' '0406' '7075626c6963' 'a019' '020101' '020100' '020100'
                          '300e' '300c' '0608' '2b06010201010100' '0500')
_SNMP_TRAP = bytes.fromhex('3027' '020100' '0406' '7075626c6963' 'a41a' '0607' '2b06010401bf08'
                           '4004' 'c0000201' '020100' '020100' '430100' '3000')

#: A RADIUS Access-Request of a User-Name ``user1`` (RFC 2865, section 4.1),
#: which each RADIUS port reads, as none is bound to a Code.
_RADIUS_REQUEST = bytes.fromhex('0101001b') + bytes(range(16)) + bytes.fromhex('0107') + b'user1'

#: A RIPv2 Response of a route to 10.0.0.0/24 at metric 1 (RFC 2453, section 4).
_RIP_RESPONSE = bytes.fromhex('02020000' '00020000' '0a000000' 'ffffff00' '00000000' '00000001')

#: A RIPng Request for the whole routing table: prefix ``::``, prefix length 0
#: and metric 16 (RFC 2080, section 2.4.1).
_RIPNG_REQUEST = bytes.fromhex('01010000') + bytes(16) + bytes.fromhex('00000010')

#: An MPLS label stack of one entry, label 16 with its S bit set and a TTL of 64,
#: then a payload that, as no binding names label 16, stays raw (RFC 3032 section 2.2).
_MPLS_STACK = bytes.fromhex('00010140') + b'\x01\x02\x03\x04'

#: The payload each registered port is probed with, as a datagram's destination port.
_PORT_PAYLOAD = {
    53: _DNS_MESSAGE,
    67: _DHCP_MESSAGE,
    68: _DHCP_MESSAGE,
    80: b'GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n',
    123: _NTP_REQUEST,
    161: _SNMP_GET,
    162: _SNMP_TRAP,
    520: _RIP_RESPONSE,
    521: _RIPNG_REQUEST,
    546: _DHCPV6_SOLICIT,
    547: _DHCPV6_SOLICIT,
    1701: _L2TP_DATA,
    1812: _RADIUS_REQUEST,
    1813: _RADIUS_REQUEST,
    3799: _RADIUS_REQUEST,
    5684: _DTLS_RECORD,
    6635: _MPLS_STACK,
    8080: b'GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n',
}


def _registry() -> 'Any':
    from pcapkit.protocols.transport.udp.protocol import UDP
    return UDP.__proto__


def _dstport_registry() -> 'Any':
    from pcapkit.protocols.transport.udp.protocol import UDP
    return UDP.__dstport__


def _build(port: 'int') -> 'Any':
    payload = _PORT_PAYLOAD.get(port)
    if payload is None:
        raise LookupError(f'udp: no payload builder for port {port!r}')
    frame = generator._ethernet(0x0800, generator._ip4(17, generator._udp(port, payload)))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=1), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('udp', _registry, _build),
    generator.Family('udp-dstport', _dstport_registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'udp/53': ('pcapkit.protocols.application.dns.protocol', 'DNS'),
    'udp/67': ('pcapkit.protocols.application.dhcp.protocol', 'DHCP'),
    'udp/68': ('pcapkit.protocols.application.dhcp.protocol', 'DHCP'),
    'udp/80': ('pcapkit.protocols.application.http.protocol', 'HTTP'),
    'udp/123': ('pcapkit.protocols.application.ntp.protocol', 'NTP'),
    'udp/161': ('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
    'udp/162': ('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
    'udp/520': ('pcapkit.protocols.application.rip.protocol', 'RIP'),
    'udp/521': ('pcapkit.protocols.application.ripng.protocol', 'RIPng'),
    'udp/546': ('pcapkit.protocols.application.dhcpv6.protocol', 'DHCPv6'),
    'udp/547': ('pcapkit.protocols.application.dhcpv6.protocol', 'DHCPv6'),
    'udp/1701': ('pcapkit.protocols.link.l2tp.protocol', 'L2TP'),
    'udp/1812': ('pcapkit.protocols.application.radius.protocol', 'RADIUS'),
    'udp/1813': ('pcapkit.protocols.application.radius.protocol', 'RADIUS'),
    'udp/3799': ('pcapkit.protocols.application.radius.protocol', 'RADIUS'),
    'udp/5684': ('pcapkit.protocols.application.dtls.protocol', 'DTLS'),
    'udp/8080': ('pcapkit.protocols.application.http.protocol', 'HTTP'),
    'udp-dstport/6635': ('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
}
