# -*- coding: utf-8 -*-
"""The ``tcp`` family: ``TCP.__proto__``, keyed by port (#496).

A family module of :file:`examples/generators/dispatch.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/dispatch.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: A minimal, genuine TLS record: ``application_data`` (23), legacy version
#: 3.3, and a zero-length fragment -- content type and legacy version both in
#: range, and the (zero) declared length fits the (zero) remaining buffer, so
#: :meth:`SSL._validate_tls_record <pcapkit.protocols.application.ssl.protocol.SSL._validate_tls_record>`
#: accepts it rather than degrading it to :class:`Raw`.
_TLS_RECORD = b'\x17\x03\x03\x00\x00'

#: A DNS query for the root's A record behind the TCP length field, whose
#: 17 octets count the header and the question (RFC 1035 section 4.2.2).
_DNS_MESSAGE = bytes.fromhex('0011' '0001 0100 0001 0000 0000 0000' '00 0001 0001')

#: An MQTT 3.1.1 CONNECT with a clean session, a keep-alive of 60 seconds and the
#: client identifier ``probe`` (MQTT Version 3.1.1, section 3.1).
_MQTT_CONNECT = bytes.fromhex('1011' '00044d515454' '04' '02' '003c' '000570726f6265')

#: A BGP KEEPALIVE, its header alone (RFC 4271 section 4.4).
_BGP_KEEPALIVE = b'\xff' * 16 + b'\x00\x13\x04'

#: The payload each registered port is probed with.
_PORT_PAYLOAD = {
    20: b'binary-file-contents',
    21: b'USER anonymous\r\n',
    22: b'SSH-2.0-probe\r\n',
    25: b'EHLO probe.invalid\r\n',
    53: _DNS_MESSAGE,
    80: b'GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n',
    110: b'USER probe\r\n',
    119: b'CAPABILITIES\r\n',
    143: b'a001 CAPABILITY\r\n',
    179: _BGP_KEEPALIVE,
    443: _TLS_RECORD,
    587: b'EHLO probe.invalid\r\n',
    1883: _MQTT_CONNECT,
    8080: b'GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n',
}


def _registry() -> 'Any':
    from pcapkit.protocols.transport.tcp.protocol import TCP
    return TCP.__proto__


def _build(port: 'int') -> 'Any':
    payload = _PORT_PAYLOAD.get(port)
    if payload is None:
        raise LookupError(f'tcp: no payload builder for port {port!r}')
    frame = generator._ethernet(0x0800, generator._ip4(6, generator._tcp(port, payload)))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=1), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('tcp', _registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'tcp/20': ('pcapkit.protocols.application.ftp_data.protocol', 'FTP_DATA'),
    'tcp/21': ('pcapkit.protocols.application.ftp.protocol', 'FTP'),
    'tcp/22': ('pcapkit.protocols.application.ssh.protocol', 'SSH'),
    'tcp/25': ('pcapkit.protocols.application.smtp.protocol', 'SMTP'),
    'tcp/53': ('pcapkit.protocols.application.dns.protocol', 'DNS'),
    # The version-identifying proxy (#682), as for ``udp/80`` and ``udp/8080``;
    # it dispatches to HTTPv1 or HTTPv2 (#2524).
    'tcp/80': ('pcapkit.protocols.application.http.protocol', 'HTTP'),
    'tcp/110': ('pcapkit.protocols.application.pop3.protocol', 'POP3'),
    'tcp/119': ('pcapkit.protocols.application.nntp.protocol', 'NNTP'),
    'tcp/143': ('pcapkit.protocols.application.imap.protocol', 'IMAP'),
    # The version-dispatching BGP base, which gives BGPv4 for the probe's message.
    'tcp/179': ('pcapkit.protocols.application.bgp.protocol', 'BGP'),
    'tcp/443': ('pcapkit.protocols.application.tls.protocol', 'TLS'),
    'tcp/587': ('pcapkit.protocols.application.smtp.protocol', 'SMTP'),
    # The version-dispatching MQTT base, which the probe's CONNECT sends to MQTTv311.
    'tcp/1883': ('pcapkit.protocols.application.mqtt.protocol', 'MQTT'),
    'tcp/8080': ('pcapkit.protocols.application.http.protocol', 'HTTP'),
}
