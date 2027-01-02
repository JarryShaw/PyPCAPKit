# -*- coding: utf-8 -*-
"""Each duplicated RFC-fixed constant has one home, and its readers import it.

Ruling 7 on GitHub issue #1726, tracked as #1739: a protocol constant that the
RFC (or the file format) fixes, and that more than one module spelled out, is
defined once, in that protocol's ``const`` module (#2896) or its
:mod:`pcapkit.const` module, or in :mod:`pcapkit.corekit.const` once code beyond
the protocol reads it (#2883), and every reader imports it from there. Such a
constant is never configurable, and no other module re-exports it.

These checks pin that:

* :class:`TestHomes` -- each constant is defined in its home, with the value the
  RFC or the format gives it;
* :class:`TestOneDefinition` -- no other module under :mod:`pcapkit` assigns the
  name, at module or class level, and none spells the distinctive literals (the
  PCAP and PCAP-NG magic numbers and the PCAP timestamp resolutions) itself;
* :class:`TestReaders` -- each reader imports the constant from its home and
  reads it, and :mod:`pcapkit.toolkit.pypcapfile`, a reader of several, binds
  none of those names at all;
* :class:`TestNotReinlined` -- no module in :data:`SWEPT`, the homes included,
  spells a homed value anywhere but in the home's own definition, or as a
  field width, which a value helper takes or ``__proto_bits__`` declares (see
  :func:`_field_widths`): not as an
  operand, a call argument, a subscript, a default, a returned value, a tuple
  or table element, a branch of a conditional, nor an assignment at any level.
  Each match that means something else is listed in :data:`NOT_A_COPY` or
  :data:`UNRELATED` with the reason, and the values that are equal but not the
  same constant in :data:`DISTINCT`.

The source checks read each module with :mod:`ast` rather than importing it.
:mod:`pcapkit.vendor` and :mod:`pcapkit.const` are generated and are not read.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import ast
import importlib
import pathlib
import sys
import unittest

#: Test tier (#1958): checks that each RFC constant has one home, a question about the
#: tree.
__tier__ = 'LATEST'

#: Repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The package directory.
PACKAGE = ROOT / 'pcapkit'

#: Each consolidated constant: its home module, its name and its value.
HOMES = (
    ('pcapkit.corekit.const.ip_header', 'IPV4_HEADER_LEN', 20),
    ('pcapkit.corekit.const.ip_header', 'IPV6_HEADER_LEN', 40),
    ('pcapkit.corekit.const.ip_header', 'IPV6_NEXT_HEADER_OFFSET', 6),
    ('pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH', 65535),
    ('pcapkit.corekit.const.ip_header', 'AH_HEADER_LEN', 12),
    ('pcapkit.corekit.const.tcp_header', 'TCP_MIN_HEADER_LEN', 20),
    ('pcapkit.corekit.const.tcp_header', 'TCP_DATA_OFFSET_OCTET', 12),
    ('pcapkit.protocols.transport.dccp.const', 'DCCP_MIN_HEADER_LEN', 12),
    ('pcapkit.protocols.misc.pcap.header.const', 'GLOBAL_HEADER_LEN', 24),
    ('pcapkit.corekit.const.capture', 'RECORD_HEADER_LEN', 16),
    ('pcapkit.corekit.const.capture', 'MAGIC_NUMBER', {
        b'\xa1\xb2\x3c\x4d': ('big', True),
        b'\xa1\xb2\xc3\xd4': ('big', False),
        b'\x4d\x3c\xb2\xa1': ('little', True),
        b'\xd4\xc3\xb2\xa1': ('little', False),
    }),
    ('pcapkit.corekit.const.capture', 'RESOLUTION', {False: 10 ** 6, True: 10 ** 9}),
    ('pcapkit.corekit.const.capture', 'RESOLUTION_PLACES', {False: 6, True: 9}),
    ('pcapkit.corekit.const.capture', 'BYTE_ORDER_MAGIC', 0x1A2B3C4D),
    ('pcapkit.corekit.const.capture', 'DEFAULT_RESOLUTION', 10 ** 6),
    ('pcapkit.corekit.const.capture', 'GENERIC_BLOCK_MINIMUM', 12),
    ('pcapkit.corekit.const.capture', 'BLOCK_MINIMUM', {
        0x0A0D0D0A: 28, 0x00000001: 20, 0x00000002: 32, 0x00000003: 16, 0x00000005: 24,
        0x00000006: 32, 0x0000000A: 20, 0x00000BAD: 16, 0x40000BAD: 16,
    }),
)

#: Names a module other than their home must not define, each with a module
#: that must not define it (#1739). ``MAGIC_NUMBER`` stays a class attribute of the PCAP
#: and PCAP-NG engines -- the extractor dispatches on it -- but is built from
#: the home rather than spelled out, which :class:`TestOneDefinition` checks
#: through the literals.
OLD_NAMES = (
    ('pcapkit/toolkit/pypcapfile.py', 'TCP_MIN_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'IPV4_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'IPV6_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'AH_HEADER_LEN'),
    ('pcapkit/foundation/reassembly/ip/reassembly.py', '_MAX_LENGTH'),
    ('pcapkit/foundation/reassembly/ipv6/reassembly.py', '_IPV6_HDR_LEN'),
    ('pcapkit/foundation/reassembly/ipv6/reassembly.py', '_IPV6_NEXT_HEADER'),
    ('pcapkit/dumpkit/pcap.py', '_RESOLUTION'),
    ('pcapkit/protocols/misc/pcap/header/protocol.py', '_MAGIC_NUM'),
    ('pcapkit/foundation/engines/pcapng.py', 'BLOCK_MINIMUM'),
    ('pcapkit/foundation/engines/pcapng.py', 'BYTE_ORDER_MAGIC'),
    # #3520: ICMPv6's DNSSL name cap, the domain name cap of pcapkit.corekit.const.domain_name.
    ('pcapkit/protocols/internet/icmpv6/const.py', 'DNSSL_NAME_LIMIT'),
)

#: Literals distinctive enough to find by value, mapped to the one file allowed
#: to spell them. ``1_000_000_000`` is also Python's nanoseconds per second, so a
#: division of :func:`time.time_ns` by it is exempt (see :func:`_time_ns_divisor`).
LITERALS = {
    b'\xa1\xb2\x3c\x4d': 'pcapkit/corekit/const/capture.py',
    b'\xa1\xb2\xc3\xd4': 'pcapkit/corekit/const/capture.py',
    b'\x4d\x3c\xb2\xa1': 'pcapkit/corekit/const/capture.py',
    b'\xd4\xc3\xb2\xa1': 'pcapkit/corekit/const/capture.py',
    b'\x0a\x0d\x0d\x0a': None,
    b'\x1a\x2b\x3c\x4d': None,
    b'\x4d\x3c\x2b\x1a': None,
    0x1A2B3C4D: 'pcapkit/corekit/const/capture.py',
    0x4D3C2B1A: None,
    10 ** 9: 'pcapkit/corekit/const/capture.py',
    10 ** 6: 'pcapkit/corekit/const/capture.py',
}

#: Each reader module, the home it imports from, and the names it imports.
READERS = (
    ('pcapkit/toolkit/scapy.py', 'pcapkit.corekit.const.ip_header', 'IPV4_HEADER_LEN'),
    ('pcapkit/toolkit/scapy.py', 'pcapkit.corekit.const.ip_header', 'IPV6_HEADER_LEN'),
    ('pcapkit/toolkit/scapy.py', 'pcapkit.corekit.const.tcp_header', 'TCP_MIN_HEADER_LEN'),
    ('pcapkit/toolkit/scapy.py', 'pcapkit.corekit.const.tcp_header', 'TCP_DATA_OFFSET_OCTET'),
    ('pcapkit/toolkit/scapy.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/toolkit/scapy.py', 'pcapkit.corekit.const.capture', 'RESOLUTION_PLACES'),
    ('pcapkit/toolkit/pcap.py', 'pcapkit.corekit.const.tcp_header', 'TCP_MIN_HEADER_LEN'),
    ('pcapkit/toolkit/pcap.py', 'pcapkit.corekit.const.tcp_header', 'TCP_DATA_OFFSET_OCTET'),
    ('pcapkit/toolkit/pcapng.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/toolkit/dpkt.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/toolkit/dpkt.py', 'pcapkit.corekit.const.capture', 'RESOLUTION_PLACES'),
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/foundation/reassembly/ip/reassembly.py', 'pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH'),
    ('pcapkit/foundation/reassembly/ipv6/reassembly.py', 'pcapkit.corekit.const.ip_header', 'IPV6_HEADER_LEN'),
    ('pcapkit/foundation/reassembly/ipv6/reassembly.py', 'pcapkit.corekit.const.ip_header',
     'IPV6_NEXT_HEADER_OFFSET'),
    ('pcapkit/foundation/reassembly/mimic.py', 'pcapkit.corekit.const.ip_header', 'IPV6_HEADER_LEN'),
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH'),
    ('pcapkit/dumpkit/pcap.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/protocols/misc/pcap/header/protocol.py', 'pcapkit.corekit.const.capture',
     'MAGIC_NUMBER'),
    ('pcapkit/protocols/misc/pcap/frame/protocol.py', 'pcapkit.corekit.const.capture',
     'RESOLUTION'),
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'pcapkit.corekit.const.capture', 'BLOCK_MINIMUM'),
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'pcapkit.corekit.const.capture', 'BYTE_ORDER_MAGIC'),
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'pcapkit.corekit.const.capture',
     'DEFAULT_RESOLUTION'),
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'pcapkit.corekit.const.capture',
     'GENERIC_BLOCK_MINIMUM'),
    ('pcapkit/foundation/engines/pcap.py', 'pcapkit.corekit.const.capture',
     'MAGIC_NUMBER'),
    ('pcapkit/foundation/engines/pcapng.py', 'pcapkit.corekit.const.capture',
     'BLOCK_MINIMUM'),
    ('pcapkit/foundation/engines/pcapng.py', 'pcapkit.corekit.const.capture',
     'BYTE_ORDER_MAGIC'),
    ('pcapkit/foundation/engines/pcapng.py', 'pcapkit.corekit.const.capture',
     'GENERIC_BLOCK_MINIMUM'),
    ('pcapkit/foundation/engines/scapy.py', 'pcapkit.corekit.const.capture',
     'RESOLUTION'),
    ('pcapkit/foundation/engines/scapy.py', 'pcapkit.corekit.const.capture',
     'DEFAULT_RESOLUTION'),
    ('pcapkit/foundation/engines/dpkt.py', 'pcapkit.corekit.const.capture',
     'RESOLUTION'),
    ('pcapkit/foundation/engines/dpkt.py', 'pcapkit.corekit.const.capture',
     'BYTE_ORDER_MAGIC'),
    ('pcapkit/foundation/engines/dpkt.py', 'pcapkit.corekit.const.capture',
     'DEFAULT_RESOLUTION'),
    ('pcapkit/foundation/engines/dpkt.py', 'pcapkit.corekit.const.capture',
     'GENERIC_BLOCK_MINIMUM'),
    ('pcapkit/foundation/engines/pcap.py', 'pcapkit.corekit.const.capture',
     'RECORD_HEADER_LEN'),
    ('pcapkit/foundation/engines/pypcapfile.py', 'pcapkit.corekit.const.capture',
     'RECORD_HEADER_LEN'),
    ('pcapkit/foundation/engines/scapy.py', 'pcapkit.corekit.const.capture',
     'RECORD_HEADER_LEN'),
    ('pcapkit/protocols/misc/pcap/frame/protocol.py', 'pcapkit.corekit.const.capture',
     'RECORD_HEADER_LEN'),
    ('pcapkit/protocols/misc/pcap/header/protocol.py', 'pcapkit.protocols.misc.pcap.header.const',
     'GLOBAL_HEADER_LEN'),
    ('pcapkit/protocols/internet/ipv4/protocol.py', 'pcapkit.corekit.const.ip_header', 'IPV4_HEADER_LEN'),
    ('pcapkit/protocols/internet/ah/protocol.py', 'pcapkit.corekit.const.ip_header', 'AH_HEADER_LEN'),
    ('pcapkit/protocols/transport/tcp/protocol.py', 'pcapkit.corekit.const.tcp_header',
     'TCP_MIN_HEADER_LEN'),
    ('pcapkit/protocols/transport/dccp/protocol.py', 'pcapkit.protocols.transport.dccp.const',
     'DCCP_MIN_HEADER_LEN'),
    ('pcapkit/protocols/transport/dccp/schema.py', 'pcapkit.protocols.transport.dccp.const',
     'DCCP_MIN_HEADER_LEN'),
    # #2883: the old homes and the other protocols, reading the constants moved to
    # pcapkit.corekit.const.
    ('pcapkit/protocols/misc/pcap/header/schema.py', 'pcapkit.corekit.const.capture', 'MAGIC_NUMBER'),
    ('pcapkit/protocols/misc/pcap/frame/schema.py', 'pcapkit.corekit.const.capture', 'RECORD_HEADER_LEN'),
    ('pcapkit/protocols/misc/pcapng/schema.py', 'pcapkit.corekit.const.capture', 'BYTE_ORDER_MAGIC'),
    ('pcapkit/protocols/misc/pcapng/schema.py', 'pcapkit.corekit.const.capture', 'GENERIC_BLOCK_MINIMUM'),
    ('pcapkit/protocols/misc/pcapng/schema.py', 'pcapkit.corekit.const.capture', 'BLOCK_MINIMUM'),
    ('pcapkit/dumpkit/pcapng.py', 'pcapkit.corekit.const.capture', 'RESOLUTION'),
    ('pcapkit/protocols/internet/ipv6/schema.py', 'pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH'),
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH'),
    ('pcapkit/protocols/internet/igmpv3/schema.py', 'pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH'),
    ('pcapkit/protocols/misc/checksum/ip_pseudo/protocol.py', 'pcapkit.corekit.const.ip_header',
     'IP_MAX_LENGTH'),
    ('pcapkit/protocols/misc/checksum/ip_pseudo/protocol.py', 'pcapkit.corekit.const.ip_header',
     'IPV6_HEADER_LEN'),
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'pcapkit.corekit.const.ip_header', 'IPV6_HEADER_LEN'),
    # #2965: the Next Header patched where AH's ICV skips a Fragment header.
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'pcapkit.corekit.const.ip_header',
     'IPV6_NEXT_HEADER_OFFSET'),
    ('pcapkit/protocols/internet/ipv4/schema.py', 'pcapkit.corekit.const.ip_header', 'IPV4_HEADER_LEN'),
    ('pcapkit/protocols/internet/ah/schema.py', 'pcapkit.corekit.const.ip_header', 'AH_HEADER_LEN'),
    ('pcapkit/protocols/transport/tcp/schema.py', 'pcapkit.corekit.const.tcp_header', 'TCP_MIN_HEADER_LEN'),
    # #3947: the size a UDP jumbogram's zero Length needs.
    ('pcapkit/protocols/transport/udp/protocol.py', 'pcapkit.corekit.const.ip_header', 'IP_MAX_LENGTH'),
    # #3520: the DNSSL option's name cap.
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'pcapkit.corekit.const.domain_name', 'NAME_LIMIT'),
)

#: Readers that reach a home as a module attribute, ``Module.NAME``, rather than
#: importing the name: the module, the home's module path and the name.
#: :mod:`pcapkit.toolkit.pypcapfile` does so because binding the homed names it
#: reads would re-export them (see :meth:`TestReaders.test_pypcapfile_binds_none`).
ATTRIBUTE_READERS = (
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.ip_header', 'IPV4_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.ip_header', 'IPV6_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.ip_header', 'IPV6_NEXT_HEADER_OFFSET'),
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.ip_header', 'AH_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.tcp_header', 'TCP_MIN_HEADER_LEN'),
    ('pcapkit/toolkit/pypcapfile.py', 'pcapkit.corekit.const.tcp_header',
     'TCP_DATA_OFFSET_OCTET'),
)

#: The trees :class:`TestNotReinlined` sweeps.
SWEPT = ('pcapkit/protocols', 'pcapkit/foundation', 'pcapkit/toolkit', 'pcapkit/dumpkit')

#: Values the sweep leaves to :meth:`TestOneDefinition.test_literals_at_home`,
#: which finds them anywhere because they are distinctive.
DISTINCTIVE = (10 ** 6, 10 ** 9, 0x1A2B3C4D)

#: Sweep hits of a homed value that are not a copy of it, one expression each:
#: the module, the expression (see :func:`_context`) and why. A hit here is in a
#: module whose own protocol owns a constant of that value, or that reads one.
#: Sorted, so that entries for unrelated modules land apart (#2615).
NOT_A_COPY = {
    ('pcapkit/foundation/engines/dpkt.py', 'pkt.ts_high << 32'):
        'a bit width: the high half of a 64-bit timestamp',
    ('pcapkit/foundation/engines/dpkt.py', 'version == 6'):
        'the IP version number',
    ('pcapkit/foundation/engines/dpkt.py', '{24: ip6}'):
        'the BSD loopback address family of IPv6 on NetBSD and OpenBSD',
    ('pcapkit/foundation/engines/dpkt.py', '{28: ip6}'):
        'the BSD loopback address family of IPv6 on FreeBSD',
    ('pcapkit/foundation/engines/pcap.py', 'head[8:12]'):
        "a record header's incl_len field, octets 8 to 12",
    ('pcapkit/foundation/engines/pcapng.py', 'head[8:12]'):
        "the Byte-Order Magic field of a Section Header Block, octets 8 to 12",
    ('pcapkit/foundation/engines/pcapng.py', 'self._peek(12)'):
        "the first 12 octets of a block -- type, length and a Section Header Block's "
        'Byte-Order Magic -- not the generic block minimum',
    ('pcapkit/foundation/engines/pcapng.py', 'self._peek(16)'):
        "a Decryption Secrets Block up to its Secrets Length, not a block minimum",
    ('pcapkit/foundation/engines/pcapng.py', 'self._peek(16)[12:16]'):
        "a Decryption Secrets Block's Secrets Length field, octets 12 to 16",
    ('pcapkit/foundation/engines/scapy.py', 'len(options) >= 12'):
        'an if_tsoffset option: 4 octets of header and 8 of value',
    ('pcapkit/foundation/engines/scapy.py', 'options[4:12]'):
        'the 8-octet value of an if_tsoffset option',
    ('pcapkit/foundation/reassembly/mimic.py', 'info.header[4:6]'):
        "the fixed IPv6 header's Payload Length field, octets 4 to 6 (:rfc:`8200#section-3`), "
        'not the Next Header offset',
    ('pcapkit/foundation/registry/protocols/link.py', '0 <= code <= 65535'):
        'the 16-bit width of a SNAP PID, not an IP length',
    ('pcapkit/foundation/traceflow/tcp/traceflow.py', 'packet.header[13] & 0x10'):
        'the ACK bit of the TCP flags octet (:rfc:`9293#section-3.1`), not a pcap record header',
    ('pcapkit/protocols/application/dtls/const.py', '_CIPHERTEXT_MIN_LENGTH = 16'):
        "the shortest DTLS 1.3 ciphertext, the record-number sample length "
        '(:rfc:`9147#section-4.2.3`), not a pcap record header',
    ('pcapkit/protocols/application/dtls/schema.py', 'NumberField(length=6)'):
        "DTLS's 48-bit sequence_number (:rfc:`9147#section-4`), not the IPv6 Next "
        'Header offset',
    ('pcapkit/protocols/application/dtls/schema.py', "{'epoch': (6, 2)}"):
        "the EE bits of a DTLS 1.3 unified header, at bit 6 of its first octet "
        '(:rfc:`9147#section-4.1`), not the IPv6 Next Header offset',
    ('pcapkit/protocols/application/imap/const.py', '2 ** 32'):
        "the bit width of an IMAP number (:rfc:`9051#section-9`), not an Enhanced Packet "
        'Block minimum',
    ('pcapkit/protocols/application/ssl/const.py',
     '_CACHED_INFO_SHA256_TYPES, _CACHED_INFO_HASH_LENGTH = frozenset({1, 2}), 32'):
        "a SHA-256 cached_info hash_value (:rfc:`7924#section-5`), not an Enhanced Packet "
        'Block minimum',
    ('pcapkit/protocols/application/ssl/const.py', '_DELEGATE_TOKEN_LENGTH = 32'):
        "a TLMSP DelegateToken's token_length (ETSI TS 103 523-2 V1.2.1 clause C.2.3.2), not an "
        'Enhanced Packet Block minimum',
    ('pcapkit/protocols/application/ssl/const.py', '_DTLS10_COOKIE_MAX_LENGTH = 32'):
        'the longest DTLS 1.0 ClientHello cookie (:rfc:`4347#section-4.2.1`), not an Enhanced '
        'Packet Block minimum',
    ('pcapkit/protocols/application/ssl/const.py', '_SESSION_ID_MAX_LENGTH = 32'):
        'the longest TLS/DTLS legacy_session_id (:rfc:`9846#section-4.2.2`), not an Interface '
        'Description Block minimum',
    ('pcapkit/protocols/application/ssl/const.py', '_TRUST_ANCHOR_ID_MAX = 32'):
        'the longest TrustAnchorID (draft-ietf-tls-trust-anchor-ids-08 section 4), not an '
        'Enhanced Packet Block minimum',
    ('pcapkit/protocols/application/ssl/const.py', 'frozenset(32)'):
        "a SHA-256 external_id_hash binding_hash (:rfc:`8844#section-3.2`), not an Enhanced "
        'Packet Block minimum',
    ('pcapkit/protocols/application/ssl/protocol.py', '0 <= cipher_suite <= 65535'):
        "a CipherSuite's two octets (:rfc:`5246#section-7.4.1.2`), not an IP total length",
    ('pcapkit/protocols/application/ssl/protocol.py', '6 + len(item.identity)'):
        "a PskIdentity's identity length and obfuscated_ticket_age octets "
        '(:rfc:`9846#section-4.3.11`), not the IPv6 Next Header offset',
    ('pcapkit/protocols/application/ssl/protocol.py', 'len(binder) < 32'):
        'the shortest PskBinderEntry (:rfc:`9846#section-4.3.11`), not an Interface Description '
        'Block minimum',
    ('pcapkit/protocols/application/ssl/protocol.py', 'octets[6:8]'):
        "an outer ECHClientHello's enc length, after its type, cipher_suite and config_id "
        '(:rfc:`9849#section-5`), not the IPv6 Next Header offset',
    ('pcapkit/protocols/application/ssl/protocol.py', 'self._read_octets(size=32)'):
        "a TLS/DTLS ClientHello/ServerHello Random is 32 octets (:rfc:`9846#section-4.2.2`), "
        'not an Interface Description Block minimum',
    ('pcapkit/protocols/application/sslv2/protocol.py', "b'\\x00' * 16"):
        "the default length of an SSLv2 CLIENT-HELLO challenge or SERVER-HELLO "
        "connection ID (the draft's own 16-32 octet minimum), not the PCAP classic "
        'record header length',
    ('pcapkit/protocols/internet/icmpv6/const.py', 'MLDV2_QUERY_SOURCES_OFFSET = 28'):
        "the octets ahead of an MLDv2 Query's Source Addresses (:rfc:`9777#section-5.1`), not a "
        'PCAP-NG block length',
    ('pcapkit/protocols/internet/icmpv6/const.py', '{Enum_Type.Certification_Path_Advertisement_Message: 12}'):
        "the octets ahead of a Certification Path Advertisement's options (:rfc:`3971#section-6.4.2`), "
        'not an AH header length',
    ('pcapkit/protocols/internet/igmpv3/protocol.py', 'len(record_list) <= num_group_records <= 65535'):
        "the 16-bit Number of Group Records field's maximum (:rfc:`3376#section-4.2.1`), not an "
        'IP total length',
    ('pcapkit/protocols/internet/ip/protocol.py', '__versions__ = ((4, _IPV4), (6, _IPV6))'):
        'the IP version number, not the Next Header offset',
    ('pcapkit/protocols/internet/ipv6/protocol.py', "schema.hextet['version'] != 6"):
        'the IP version number, not the Next Header offset',
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'self._import_next_layer(version=6)'):
        'the IP version number, not the Next Header offset',
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'version != 6'):
        'the IP version number, not the Next Header offset',
    ('pcapkit/protocols/internet/ipv6/protocol.py', "{'version': 6}"):
        'the IP version number, not the Next Header offset',
    ('pcapkit/protocols/link/frad/schema.py', "{'cr': (6, 1)}"):
        'the C/R bit at bit offset 6 of a Q.922 address field (:rfc:`2427#section-3`), '
        'not the IPv6 Next Header offset',
    ('pcapkit/protocols/link/frad/schema.py', "{'dlci_hi': (0, 6)}"):
        "the 6-bit width of a Q.922 address field's high-order DLCI bits "
        '(:rfc:`2427#section-3`), not the IPv6 Next Header offset',
    ('pcapkit/protocols/link/frad/schema.py', "{'fecn': (12, 1)}"):
        'the FECN bit at bit offset 12 of a Q.922 address field (:rfc:`2427#section-3`), '
        'not the TCP Data Offset octet',
    ('pcapkit/protocols/link/gre/protocol.py', 'return 16'):
        "GRE's own longest possible header -- the 4-octet base plus all three optional "
        'extensions at 4 octets each (:rfc:`2784`/:rfc:`2890`) -- not a PCAP record header',
    ('pcapkit/protocols/link/gre/schema.py', "{'reserved_2': (4, 9)}"):
        "the 9-bit span bits 4-12 leave of RFC 2784's 12-bit Reserved0 once RFC 2890 "
        'carves ``K``/``S`` out of it (:rfc:`2890#section-2`), not a PCAP-NG resolution-places '
        'table',
    ('pcapkit/protocols/link/linux_sll1/protocol.py', 'return 16'):
        'the fixed length of the LINUX_SLL (v1) header, not the PCAP record header',
    ('pcapkit/protocols/link/linux_sll2/protocol.py', 'return 20'):
        'the fixed length of the LINUX_SLL2 header, not the IPv4 or TCP minimum header',
    ('pcapkit/protocols/link/radiotap/schema.py', "{'bss_color': (19, 6)}"):
        "the 6-bit BSS color at bit 19 of the U-SIG field's common word, not the IPv6 Next Header offset",
    ('pcapkit/protocols/link/radiotap/schema.py', "{'phy_version': (12, 3)}"):
        "the PHY version at bit 12 of the U-SIG field's common word, not the TCP Data Offset octet",
    ('pcapkit/protocols/link/radiotap/schema.py', "{'ru_offset': (8, 6)}"):
        "the 6-bit RU allocation offset of the HE field's data2, not the IPv6 Next Header offset",
    ('pcapkit/protocols/link/snap/protocol.py', 'oui >> 16'):
        'a bit shift: the first octet of a 24-bit OUI, printed in hex',
    ('pcapkit/protocols/link/snap/protocol.py',
     "{(0x00000C, 0x2000): ModuleDescriptor('pcapkit.protocols.application.cdp.protocol', 'CDP')}"):
        "Cisco's OUI 00-00-0C beside CDP's PID, the key of a SNAP.__pid__ entry, not a header length or offset",
    ('pcapkit/protocols/misc/pcap/frame/protocol.py', 'version == 6'):
        'the IP version number, not the decimal places of a resolution',
    ('pcapkit/protocols/misc/pcapng/const.py', "{'crc_error': (24, 1)}"):
        'an epb_flags bit offset, not an Interface Statistics Block',
    ('pcapkit/protocols/misc/pcapng/const.py', "{'reserved': (12, 12)}"):
        'an epb_flags bit-field: 12 reserved bits from bit 12',
    ('pcapkit/protocols/misc/pcapng/const.py', "{'unaligned_error': (28, 1)}"):
        'an epb_flags bit offset, not a Section Header Block',
    ('pcapkit/protocols/misc/pcapng/protocol.py', '(body + bytes(16))[4:16]'):
        'an epb_hash option body padded to its 16-octet MD5 digest',
    ('pcapkit/protocols/misc/pcapng/protocol.py', '(body + bytes(20))[:20]'):
        'an epb_hash option body padded to its 20-octet SHA-1 digest',
    ('pcapkit/protocols/misc/pcapng/protocol.py', '16 + _utf8_length(records)'):
        'an IPv6 name record is 16 octets of address, not a block',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'Schema_IF_MACAddrOption(length=6)'):
        'a MAC address option is 6 octets',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'Schema_NS_DNSIP6AddrOption(length=16)'):
        'an IPv6 address option is 16 octets, not a Simple Packet Block',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'bytes(16)'):
        'an epb_hash option body padded to its 16-octet MD5 digest',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'bytes(20)'):
        'an epb_hash option body padded to its 20-octet SHA-1 digest',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'def _make_mac_addr(size=6)'):
        "the base MAC maker's 6-octet default, which the override repeats, not the IPv6 Next "
        'Header offset',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'held >= 16'):
        "the octets through a Section Header Block's Minor Version, not a Simple Packet Block",
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'schema.addr_high << 16'):
        'a bit width: the high half of a 32-bit address',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'short_address >> 16'):
        'a bit width: the high half of a 32-bit address',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'timestamp_high << 32'):
        'a bit width: the high half of a 64-bit timestamp',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'ts_info >> 32'):
        'a bit width: the high half of a 64-bit timestamp',
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'version == 6'):
        'the IP version number, not the decimal places of a resolution',
    ('pcapkit/protocols/misc/pcapng/schema.py', 'BytesField(length=16)'):
        'an IPv6 address is 16 octets',
    ('pcapkit/protocols/misc/pcapng/schema.py', 'BytesField(length=6)'):
        'a MAC address is 6 octets',
    ('pcapkit/protocols/misc/pcapng/schema.py', 'magic == 12'):
        'the Block Total Length of a 12-octet Section Header Block read where the '
        'Byte-Order Magic belongs, spelled as the octets read to pair with the '
        'byte-swapped 0x0C000000 beside it',
    ('pcapkit/protocols/misc/pcapng/schema.py', 'magic in (BYTE_ORDER_MAGIC, 12)'):
        'the same octets read where the Byte-Order Magic belongs, paired with the '
        'byte-swapped 0x0C000000 beside it, as in the check above',
    ('pcapkit/protocols/misc/pcapng/schema.py', "pkt['length'] - 16"):
        'an IPv6 name record is 16 octets of address, not a block',
    ('pcapkit/protocols/misc/pcapng/schema.py', "{'byteorder': (32, 32)}"):
        "a bit-field: a Section Header Block's Byte-Order Magic, the 32 bits after "
        'its Block Total Length, not a Packet Block',
    ('pcapkit/protocols/protocol.py', '2 ** 16'):
        "the exponent past the Quick-Start rate code's four bits, N = 16 "
        '(:rfc:`4782#section-3.1`), not a PCAP record header length',
    ('pcapkit/protocols/protocol.py', '40 * 2 ** 16'):
        "the first rate the Quick-Start rate code's four bits cannot carry, K * 2 ** 16 "
        '(:rfc:`4782#section-3.1`), not the IPv6 header length',
    ('pcapkit/protocols/protocol.py', '40 * 2 ** code'):
        "the Quick-Start rate unit, K = 40 kbps (:rfc:`4782#section-3.1`), not the IPv6 "
        'header length',
    ('pcapkit/protocols/protocol.py', 'def _make_mac_addr(size=6)'):
        'a MAC address is 6 octets (IEEE 802), not the IPv6 Next Header offset',
    ('pcapkit/protocols/protocol.py', 'rate // 40'):
        "the Quick-Start rate unit, K = 40 kbps (:rfc:`4782#section-3.1`), not the IPv6 "
        'header length',
    ('pcapkit/protocols/transport/tcp/protocol.py', '(4, 12, 20, 22, 24)[present]'):
        'the MP_CAPABLE option lengths, :rfc:`8684#section-3.1`',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'Schema_MPTCPFallback(length=12)'):
        'an MP_FAIL option is 12 octets',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'Schema_MPTCPFastclose(length=12)'):
        'an MP_FASTCLOSE option is 12 octets',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'Schema_MPTCPJoinSYN(length=12)'):
        'an MP_JOIN SYN option is 12 octets',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'bytes(20)'):
        'an MP_JOIN SYN/ACK HMAC default of 20 octets',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'schema.length > 12'):
        'an MP_CAPABLE option length, not the Data Offset octet',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'schema.length > 20'):
        'a field offset within the MP_CAPABLE option, not the minimum header length',
    ('pcapkit/protocols/transport/tcp/protocol.py', 'schema.length not in (8, 10, 16, 18, 20, 22, 28, 30)'):
        'the MP_ADD_ADDR option lengths, :rfc:`8684#section-3.4.1`',
    ('pcapkit/protocols/transport/tcp/protocol.py',
     "{20: ModuleDescriptor('pcapkit.protocols.application.ftp_data.protocol', 'FTP_DATA')}"):
        'the FTP data port, not the minimum header length',
    ('pcapkit/protocols/transport/tcp/schema.py', 'BytesField(length=20)'):
        'an MPTCP MP_JOIN SYN/ACK truncated HMAC is 20 octets',
    ('pcapkit/protocols/transport/tcp/schema.py', "pkt['length'] > 12"):
        'an MP_CAPABLE option length, not the Data Offset octet',
    ('pcapkit/protocols/transport/tcp/schema.py', "pkt['length'] > 20"):
        'an MP_CAPABLE option length, not the minimum header length',
    ('pcapkit/protocols/transport/tcp/schema.py', "pkt['length'] in (20, 22, 28, 30)"):
        'the MP_ADD_ADDR option lengths with an IPv6 address, not the minimum header length',
    ('pcapkit/protocols/transport/tcp/schema.py', "{'reserved': (4, 12)}"):
        'an MPTCP bit-field: 12 reserved bits after the 4-bit subtype, not the Data '
        'Offset octet',
    ('pcapkit/toolkit/dpkt.py', '_fragment(6)'):
        'the IP version number',
    ('pcapkit/toolkit/dpkt.py', 'version == 6'):
        'the IP version number',
    ('pcapkit/toolkit/pcap.py', 'octets[8:12]'):
        "a TCP header's Acknowledgment Number, octets 8 to 12",
    ('pcapkit/toolkit/pypcapfile.py', 'len(raw) == 6'):
        'a MAC address is 6 octets',
    ('pcapkit/toolkit/pypcapfile.py', '{Enum_TransType.IPv6: 6}'):
        'the IP version an IPv6-in-IP tunnel carries, not the Next Header offset',
}

#: Sweep hits of a homed value in a module whose own protocol owns no constant
#: of that value, nor reads one: the module mapped to the values left there and
#: why. A value not listed still fails, so a copy added later is still caught.
#: Sorted, so that entries for unrelated modules land apart (#2615).
UNRELATED = {
    'pcapkit/foundation/engines/pypcapfile.py': ((12,), 'the Python 3.12 version ceiling of '
                                                 'PyPCAPFile, not a length'),
    'pcapkit/protocols/application/asap/const.py': ((6,), 'the ASAP_HANDLE_RESOLUTION_RESPONSE '
                                                    'message type (RFC 5352 section 2.2.6)'),
    'pcapkit/protocols/application/bgp/const.py': ((6, 9, 16, 24, 32), 'the 6 octets of a BGP-2 '
                                                   'OPEN up to its Authentication Data (RFC 1163 '
                                                   'section 4.2) and of a BGP-1 Network and its '
                                                   'Metric (RFC 1105 section 3.4), the '
                                                   'BGP-1 NOTIFICATION Opcodes 6 and 9 (RFC 1105 '
                                                   'section 3.5), the 16-octet Marker (RFC 1163 and '
                                                   'RFC 4271 section 4.1), the Extended Length and '
                                                   'Partial bits of the Attribute Flags (RFC 1163 '
                                                   'and RFC 4271 section 4.3), and the 16 and 24 '
                                                   'bits of the network number of a class B and a '
                                                   'class C address (RFC 791 section 3.2)'),
    'pcapkit/protocols/application/bgp/mimic.py': ((6, 32), 'the message Type 6, whose Length '
                                                   'Wireshark flags and which it reads as a '
                                                   'dynamic capability message, the Action bits '
                                                   'and Length octet of an Address Prefix ORF '
                                                   'entry, and the 32 bits of an IPv4 prefix'),
    'pcapkit/protocols/application/bgp/protocol.py': ((65535,), 'the 16-bit AFI of an ADD-PATH family '
                                                      '(RFC 4760 section 3)'),
    'pcapkit/protocols/application/bgpv2/protocol.py': ((6,), 'the Authentication Data at octet 6 '
                                                        'of an OPEN (RFC 1163 section 4.2)'),
    'pcapkit/protocols/application/bgpv2/schema.py': ((16,), 'the 16-octet Marker (RFC 1163 section '
                                                      '4.1)'),
    'pcapkit/protocols/application/bgpv3/protocol.py': ((9,), 'the BGP Identifier at octets 5 to 9 '
                                                        'and the Authentication Code at octet 9 of '
                                                        'an OPEN (RFC 1267 section 4.2)'),
    'pcapkit/protocols/application/bgpv3/schema.py': ((16,), 'the 16-octet Marker (RFC 1267 section '
                                                      '4.1)'),
    'pcapkit/protocols/application/bgpv4/const.py': ((6, 9, 12, 16, 32), 'the Attribute Type Codes 6, '
                                                     '9, 16 and 32 (RFC 4271 section 5.1.6, RFC 4456 '
                                                     'section 8, RFC 4360 section 2, RFC 8092 section '
                                                     '3), a 6-octet AGGREGATOR, a 12-octet large '
                                                     'community, an IPv6 address of 16 octets and a '
                                                     'next hop of 16 or 32 (RFC 2545 section 3), and '
                                                     'the extended community subtypes 6 to 9 Scapy '
                                                     'reads by a class'),
    'pcapkit/protocols/application/bgpv4/mimic.py': ((6, 16, 20, 32), 'the Maximum Length octet at '
                                                     'octet 6 of an Address Prefix ORF entry, an '
                                                     'IPv6 next hop of 16 or 32 octets with its '
                                                     'link-local half at octet 20 (RFC 2545 '
                                                     'section 3), and the 32 bits of an IPv4 '
                                                     'prefix'),
    'pcapkit/protocols/application/bgpv4/protocol.py': ((6, 9, 12, 16, 32, 65535),
                                                        'the message Type 6 Wireshark reads as a '
                                                        'dynamic capability message, the BGP '
                                                        'Identifier and Opt Parm Len at octets 5 to '
                                                        '9 of an OPEN (RFC 4271 section 4.2), the '
                                                        '12-bit Restart '
                                                        'Time and the 6 octets of a Graceful Restart '
                                                        'capability of one address family (RFC 4724 '
                                                        'section 3), an AGGREGATOR of 6 or 8 octets '
                                                        '(RFC 6793 section 3), the 12-octet large '
                                                        'community (RFC 8092 section 3), the Action '
                                                        'bits and the Maximum Length and Length '
                                                        'octets of an Address Prefix ORF entry, an '
                                                        'IPv6 next hop of 16 or 32 octets (RFC 2545 '
                                                        'section 3), the 32 bits of an IPv4 prefix, '
                                                        'the IP versions of an address family and '
                                                        'the two-octet attribute length the '
                                                        'Extended Length bit gives (RFC 4271 '
                                                        'section 4.3)'),
    'pcapkit/protocols/application/bgpv4/schema.py': ((16,), 'the 16-octet Marker (RFC 4271 section '
                                                      '4.1)'),
    'pcapkit/protocols/application/ddp/const.py': ((6, 9, 28, 32), 'the RDMAP OpCode 6, Send with '
                                                   'Solicited Event and Invalidate (RFC 5040 '
                                                   'section 4.1), the 28-octet RDMA Read '
                                                   'Request Header and its 32-bit fields (RFC 5040 '
                                                   'section 4.4), and the Terminate Error Codes '
                                                   '0x06 and 0x09 of Figure 9 (RFC 5040 section '
                                                   '4.8)'),
    'pcapkit/protocols/application/ddp/protocol.py': ((6, 12, 16, 20, 24, 28),
                                                      'the shifts of the DDP and RDMAP control '
                                                      'bits and of the Terminate Control fields '
                                                      '(RFC 5040 section 4.8), and the octet '
                                                      'offsets of the tagged and untagged DDP '
                                                      'header fields (RFC 5041 section 4)'),
    'pcapkit/protocols/application/dhcp/const.py': ((16,), 'the length of the chaddr field '
                                                   '(RFC 2131 section 2)'),
    'pcapkit/protocols/application/dhcp/protocol.py': ((6, 16, 32),
                                                      'a MAC address of six octets, the 16-octet '
                                                      'Client Machine Identifier and the widest '
                                                      'classless route prefix'),
    'pcapkit/protocols/application/dhcpv6/const.py': ((6, 16, 32, 40),
                                                      'the 16 octets of a GeoLoc option (RFC 6225 '
                                                      'section 2.1), the SvcParamKey 6 of ipv6hint '
                                                      '(RFC 9460 section 14.3.2), and the 32- and '
                                                      '40-bit prefixes of RFC 6052 section 2.2'),
    'pcapkit/protocols/application/dhcpv6/protocol.py': ((6, 9, 12, 16, 20, 24, 65535),
                                                        'the IPv6 version, a MAC address of six '
                                                        'octets and the six a DUID-LLT gives before '
                                                        'its address, a 16-octet IPv6 address, the '
                                                        '12 and 24 octets an identity association '
                                                        'and an IA Address fix, the prefix at octet '
                                                        '9 of an IA Prefix, the digest at octet 12 '
                                                        'of an Authentication option, and a 16-bit '
                                                        'length (RFC 9915 section 21), and the 20 '
                                                        'octets of an OPTION_4RD_MAP_RULE option '
                                                        '(RFC 7600 section 4.9)'),
    'pcapkit/protocols/application/dns/const.py': ((12,), 'the DNS header length'),
    'pcapkit/protocols/application/dns/protocol.py': ((6, 16, 20, 24, 32, 40),
                                                     'DNS RDATA, EDNS(0) option and OPT TTL field '
                                                     'sizes, offsets and shifts'),
    'pcapkit/protocols/application/dns/schema.py': ((6, 9, 12), 'a label type shift and header '
                                                   'flag bit positions'),
    'pcapkit/protocols/application/enrp/const.py': ((6, 9, 12), 'the ENRP_LIST_RESPONSE and '
                                                    'ENRP_TAKEOVER_SERVER message types, and the '
                                                    '12 octets of an ENRP_HANDLE_TABLE_REQUEST and '
                                                    'an ENRP_LIST_REQUEST (RFC 5353 section 2)'),
    'pcapkit/protocols/application/enrp/protocol.py': ((12, 16), 'the 12 octets of an ENRP message '
                                                       'header with its sender and receiver IDs, '
                                                       'the 16 with an update action or a target '
                                                       'ID (RFC 5353 section 2), and the offsets '
                                                       'of those fields'),
    'pcapkit/protocols/application/forces/const.py': ((6, 16, 20, 24), 'the PacketRedirect and '
                                                      'QueryResponse message types, the '
                                                      'ASResult-TLV type (RFC 5810 appendix A.4), '
                                                      'the 24-octet common header (RFC 5810 '
                                                      "section 6.1), and the shift of its flags' "
                                                      'reserved bits'),
    'pcapkit/protocols/application/forces/protocol.py': ((12, 20, 24, 65535),
                                                         "the octet offsets of the common header's "
                                                         'correlator and flags (RFC 5810 section '
                                                         '6.1), and the most a 16-bit length field '
                                                         'holds'),
    'pcapkit/protocols/application/http/const.py': ((6, 9, 12), 'HTTP/2 frame types and flag masks'),
    'pcapkit/protocols/application/http/protocol.py': ((9,), 'the length of an HTTP/2 frame header'),
    'pcapkit/protocols/application/httpv2/protocol.py': ((6, 9), 'HTTP/2 frame header and setting sizes'),
    'pcapkit/protocols/application/httpv2/schema.py': ((6, 32),
                                                       'an HTTP/2 setting size and a flag bit'),
    'pcapkit/protocols/application/mqtt/const.py': ((12, 65535), 'the octets of a CONNECT packet through '
                                                   'its Protocol Level, and the longest UTF-8 Encoded '
                                                   'String (MQTT 3.1.1 section 1.5.3)'),
    'pcapkit/protocols/application/mqttv311/protocol.py': ((6, 32), 'the Password and Will Retain flags of '
                                                          'a CONNECT packet (MQTT 3.1.1 section 3.1.2.3)'),
    'pcapkit/protocols/application/mqttv5/const.py': ((16, 24), 'the Reason Codes No matching subscribers '
                                                     'and Continue authentication (MQTT 5.0 section 2.4)'),
    'pcapkit/protocols/application/mqttv5/protocol.py': ((6, 32), 'the Password and Will Retain flags of a '
                                                        'CONNECT packet, and the reserved bits of '
                                                        'Subscription Options (MQTT 5.0 sections 3.1.2.3 '
                                                        'and 3.8.3.1)'),
    'pcapkit/protocols/application/mstp/protocol.py': ((16, 32), 'the MSTI Configuration Message length '
                                                      'and the Learning and Forwarding flag masks '
                                                      '(IEEE 802.1Q-2022 clause 14)'),
    'pcapkit/protocols/application/mstp/schema.py': ((16, 32), 'the MSTI Configuration Message length '
                                                    'and the MST Configuration Name and Digest '
                                                    'widths (IEEE 802.1Q-2022 clause 14)'),
    'pcapkit/protocols/application/ntp/const.py': ((6, 12, 16, 24),
                                                  'the control message Mode and header length, and '
                                                  'the MAC and extension field lengths (RFC 5905 '
                                                  'section 7.3, RFC 7822 section 3, RFC 9327 section '
                                                  '2)'),
    'pcapkit/protocols/application/ntp_message/mimic.py': ((16, 20, 32),
                                                          'the MAC lengths Wireshark and Scapy split '
                                                          'by (#4338)'),
    'pcapkit/protocols/application/ntp_message/protocol.py': ((32,), 'the 32-bit halves of an NTP '
                                                             "timestamp, the two's complement of a "
                                                             '32-bit short format (RFC 5905 section '
                                                             '6), and the space opening printable '
                                                             'ASCII'),
    'pcapkit/protocols/application/ospf/protocol.py': ((16, 24),
                                              'the 24-octet OSPFv1 and OSPFv2 header length, and '
                                              'the offset 16 of the Authentication field their '
                                              'checksum leaves out (RFC 2328 appendix A.3.1), not '
                                              'a PCAP record header'),
    'pcapkit/protocols/application/ospfv1/protocol.py': ((24,), 'the OSPFv1 header length (RFC 1131 '
                                                        'section A.2)'),
    'pcapkit/protocols/application/ospfv1/schema.py': ((24,), 'the OSPFv1 header length'),
    'pcapkit/protocols/application/ospfv2/const.py': ((6, 16), 'the offset 6 of the Options in a '
                                                     'Hello body (RFC 2328 appendix A.3.2), and '
                                                     'their L-bit 0x10 (RFC 5613 section 2.1), '
                                                     'not an IPv6 Next Header offset or a PCAP '
                                                     'record header'),
    'pcapkit/protocols/application/ospfv2/protocol.py': ((24,), 'the OSPFv2 header length'),
    'pcapkit/protocols/application/ospfv2/schema.py': ((24,), 'the OSPFv2 header length'),
    'pcapkit/protocols/application/ospfv3/protocol.py': ((16,), 'the OSPFv3 header length (RFC 5340 '
                                                        'appendix A.3.1), not a PCAP record header'),
    'pcapkit/protocols/application/ospfv3/schema.py': ((16,), 'the OSPFv3 header length, not a PCAP '
                                                      'record header'),
    'pcapkit/protocols/application/radius/const.py': ((6, 16, 20), 'the 20-octet RADIUS header, its '
                                                      '16-octet Authenticator (RFC 2865 section 3), '
                                                      'and the octets of an ipv6addr, an ipv4prefix '
                                                      'and the least evs value (RFC 8044 section 3)'),
    'pcapkit/protocols/application/radius/mimic.py': ((28, 40), 'the ends of the runs of Codes 21 to 27 '
                                                      'and 40 to 45 that Wireshark lists in '
                                                      'radius_pkt_type_codes'),
    'pcapkit/protocols/application/radius/protocol.py': ((6, 16, 32), 'the T flag of a long-extended '
                                                         'value (RFC 8044 section 3.16), the IP version '
                                                         'of an IPv6 address and its 16 octets, and the '
                                                         'longest IPv4 prefix (RFC 8044 section 3.11)'),
    'pcapkit/protocols/application/rip/const.py': ((6, 9, 16, 20, 65535),
                                                   'the Triggered Request command (RFC 1582 section 3) '
                                                   'and the Update Request one (RFC 2091 section 4.1), '
                                                   'the infinity metric (RFC 1058 section 3.1), the '
                                                   '20-octet entry (RFC 2453 section 4) and the '
                                                   "authentication entry's Address Family Identifier "
                                                   '(RFC 2453 section 4.1)'),
    'pcapkit/protocols/application/rip/mimic.py': ((6, 12, 16, 20),
                                                   'the octet offsets of the fields of a '
                                                   'cryptographic authentication entry (RFC 4822 '
                                                   "section 2.1) and of a route entry's metric (RFC "
                                                   '2453 section 4), and the 16 octets of '
                                                   'Authentication Data Wireshark reads after the '
                                                   'RIPv2 Packet Length'),
    'pcapkit/protocols/application/ripv2/const.py': ((16,), 'the 16-octet Keyed-MD5 digest (RFC 2082 '
                                                     'section 3)'),
    'pcapkit/protocols/application/rserpool/const.py': ((6, 16), 'the UDP Transport and Opaque '
                                                        'Transport parameter types (RFC 5354 '
                                                        'section 3), and a 16-octet IPv6 address'),
    'pcapkit/protocols/application/rserpool/protocol.py': ((6, 12, 32, 65535),
                                                           'the IP version of an IPv6 address '
                                                           'parameter, the 12 octets a Pool '
                                                           'Element parameter fixes and its 32-bit '
                                                           'signed Registration Life (RFC 5354 '
                                                           'section 3), and the most a 16-bit '
                                                           'length field holds'),
    'pcapkit/protocols/application/rsvp/const.py': ((6, 12, 16, 20, 24, 32),
                                                    'the 20 octets of an IPv6 prefix or address '
                                                    'subobject, the Type of an Autonomous System '
                                                    'number one (RFC 3209 sections 4.3.3 and '
                                                    '4.4.1), and the octets past each field '
                                                    'Wireshark reads of a subobject or of an '
                                                    'Integrated Services parameter'),
    'pcapkit/protocols/application/rsvp/mimic.py': ((6, 12, 16), 'the octets past each field '
                                                    'Wireshark reads of an object, the 16 octets of '
                                                    'an IPv6 address among them (RFC 2205 appendix '
                                                    'A)'),
    'pcapkit/protocols/application/rsvp/protocol.py': ((6, 12, 16, 20, 24),
                                                       'the IP version of the IPv6 address a C-Type 2 '
                                                       'object holds, and its 16 octets (RFC 2205 '
                                                       'appendix A), the 12 octets of a LABEL_REQUEST '
                                                       'with a label range, the 12-bit VPI of an ATM '
                                                       'one (RFC 3209 section 4.2), and the offsets of '
                                                       "a TOKEN_BUCKET_TSPEC's terms (RFC 2210 "
                                                       'section 3.1)'),
    'pcapkit/protocols/application/simco/const.py': ((6, 9, 12, 16, 20, 24, 32),
                                                     'the attribute types 0x0006 and 0x0009 and '
                                                     'the bound past the last (RFC 4540 section '
                                                     '4.3), the sub-types 0x10, 0x14 and 0x20 (RFC '
                                                     '4540 section 4.2), and the 12 and 24 octets '
                                                     'of a full IPv4 and IPv6 address tuple (RFC '
                                                     '4540 section 4.3.8)'),
    'pcapkit/protocols/application/simco/protocol.py': ((6, 9, 16, 32, 65535),
                                                        'the shifts of the capabilities and '
                                                        'parameter set bits, the address tuple '
                                                        'attribute type, the MB type bits 0x10 and '
                                                        '0x20 (RFC 4540 section 4.3.3), the prefix '
                                                        'of a full IPv4 address, the offsets of an '
                                                        "address tuple's port fields, and the most "
                                                        'a 16-bit length field holds'),
    'pcapkit/protocols/application/snmp/asn1/_snmp.py': ((6, 9, 12, 16, 32, 65535),
                                                        'the tags, named numbers and SIZE bounds '
                                                        'pycrate_asn1c compiles from RFC 3416 and '
                                                        'RFC 3414, kept as it writes them (#3688)'),
    'pcapkit/protocols/application/snmp/const.py': ((65535,), 'the largest OCTET STRING, SIZE '
                                                   '(0..65535) (RFC 3416, section 3)'),
    'pcapkit/protocols/application/snmp/protocol.py': ((16, 20, 40), 'the UNIVERSAL 16 tag of a BER '
                                                      'SEQUENCE (ITU-T X.680, Table 1), the 20 octets '
                                                      'of the shortest SNMPv1 message, and the 40 '
                                                      'second arcs beneath an OBJECT IDENTIFIER first '
                                                      'arc of 0 or 1 (ITU-T X.690, section 8.19.4)'),
    'pcapkit/protocols/application/snmpv1/protocol.py': ((6,), 'the six components of a Trap-PDU '
                                                        '(RFC 1157, section 4.1.6)'),
    'pcapkit/protocols/application/snmpv3/const.py': ((6, 32), 'the InformRequest-PDU type, of the '
                                                     'Confirmed Class (RFC 3411, section 2.8), and '
                                                     'the longest msgUserName, SIZE (0..32) (RFC '
                                                     '3414, section 2.4)'),
    'pcapkit/protocols/application/snmpv3/protocol.py': ((6,), 'the six components of a '
                                                        'UsmSecurityParameters (RFC 3414, section '
                                                        '2.4)'),
    'pcapkit/protocols/application/ssh/protocol.py': ((6,), "the octets before a binary packet's "
                                                     'payload after its message number (RFC 4253 '
                                                     'section 6)'),
    'pcapkit/protocols/application/ssl/const.py': ((6, 9, 12, 16, 20, 24),
                                                   'cipher suite codes, and the lengths of a TLMSP '
                                                   'address, a RecordNumber, a heartbeat padding, a '
                                                   'SHA-1 hash and an external session ID'),
    'pcapkit/protocols/application/ssl/mimic.py': ((6, 9, 12, 16, 20, 24, 28),
                                                   'NamedGroup codes of the curves Scapy imports a key on'),
    'pcapkit/protocols/application/stp/protocol.py': ((6, 16, 32), 'the Agreement flag bit, the MSTI '
                                                     'Configuration Message length and the Learning '
                                                     'and Forwarding flag masks of a BPDU (IEEE '
                                                     '802.1Q-2022 clause 14)'),
    'pcapkit/protocols/application/tali/const.py': ((9, 12), 'the least LENGTH of an sccp message '
                                                    'in version 2.0 and in version 1.0 (RFC 3094 '
                                                    'sections 4.5 and 3.1)'),
    'pcapkit/protocols/application/tali/protocol.py': ((65535,), "the most TALI's own 16-bit "
                                                       'LENGTH field holds, not an IP total length'),
    'pcapkit/protocols/internet/ah/protocol.py': ((6, 20, 32), 'the IP version number the ICV is padded '
                                         "for (#2886), AH's length estimate, its 12-octet "
                                         'fixed part plus a minimal ICV, not the fixed part itself, '
                                         "and the width of an Extended Sequence Number's halves"),
    'pcapkit/protocols/internet/esp/mimic.py': ((32,), 'the 32 high-order bits of an Extended '
                                               'Sequence Number (RFC 4303 section 2.2.1)'),
    'pcapkit/protocols/internet/esp/protocol.py': ((12, 16, 24, 32), 'ESP ICV and key sizes'),
    'pcapkit/protocols/internet/hip/const.py': ((6, 16, 32), 'the six IDs a HIP_CIPHER or a '
                                                'like list holds (#3420), and HIP cipher key and '
                                                'ECDSA and EdDSA key lengths (#2939)'),
    'pcapkit/protocols/internet/hip/protocol.py': ((6, 12, 16, 20, 24, 32, 40, 65535),
                                          'HIP parameter fields and sizes; 65535 bounds the '
                                          'two-octet TLV Length a TRANSACTION_ID or OVERLAY_ID '
                                          'may declare (#2271), as it does in the schema module, '
                                          'and is not an IP total length; 24 is the offset of '
                                          'the Receiver\'s HIT HIP_SIGNATURE_2 zeroes (#2939)'),
    'pcapkit/protocols/internet/hip/schema.py': ((12, 16, 20, 65535),
                                                'HIP parameter fields, sizes and bit-fields'),
    'pcapkit/protocols/internet/hopopt/protocol.py': ((6, 16, 32), 'HOPOPT option fields, widths and sizes'),
    'pcapkit/protocols/internet/hopopt/schema.py': ((6, 16, 20), 'HOPOPT option field sizes '
                                                   'and bit-fields'),
    'pcapkit/protocols/internet/icmp/protocol.py': ((6, 12, 16, 20), "shifts to the Interface Role of an "
                                                  "Interface Information Object's C-Type (RFC 5837 "
                                                  "section 4.1) and to a CXTP header's A flag (RFC 4067 "
                                                  "section 2.5.1), the 12 octets a CTAR holds besides "
                                                  'its addresses and blocks, and the 16-octet Key Hash '
                                                  'and the 20 octets ahead of the Digital Signature of '
                                                  'a CARD MN-AR signature option (RFC 3971 section '
                                                  '5.2)'),
    'pcapkit/protocols/internet/icmp/schema.py': ((6, 9, 12, 16, 20, 24), 'bit-field offsets and widths of '
                                                 'the extension header (RFC 4884 section 7), an MPLS '
                                                 'label stack entry (RFC 4950 section 5), the CARD '
                                                 'options (RFC 4066 section 5.1.2) and the CXTP header '
                                                 '(RFC 4067 section 2.5), and an IPv6 address of 16 '
                                                 'octets'),
    'pcapkit/protocols/internet/icmpv4/protocol.py': ((16, 32), "a Router Advertisement's code 16 (RFC 5944 "
                                                    'section 2.1), and the 32-bit width of a signed '
                                                    'preference level or TTL'),
    'pcapkit/protocols/internet/icmpv4/schema.py': ((6,), "the offset of an Extended Echo Reply's 4 bit "
                                                  '(RFC 8335 section 3)'),
    'pcapkit/protocols/internet/icmpv6/const.py': ((6, 16, 24, 32, 40), 'the Trust Anchor Name Type 6 '
                                                 'of a SHA-384 Subject Key Identifier (RFC 6495; '
                                                 'not the IPv6 Next Header offset), NAT64 prefix '
                                                 'lengths a PREF64 option codes (RFC 8781 section '
                                                 '4), and the octets ahead of a Neighbor Discovery '
                                                 "message's options (RFC 4861 sections 4.1 to 4.5), "
                                                 "and an MLDv1 message's length (RFC 2710 section 3)"),
    'pcapkit/protocols/internet/icmpv6/mimic.py': ((16, 20), 'an IPv6 address is 16 octets, and the '
                                                 'fixed part of an MLDv2 multicast address record '
                                                 '20 (RFC 9777 section 5.2)'),
    'pcapkit/protocols/internet/icmpv6/protocol.py': ((6, 12, 16, 20, 24, 32), 'the IP version, an IPv6 '
                                                    'address of 16 octets, the 12 a PREF64 option '
                                                    'carries, the Route Information option sizes, the '
                                                    '20 octets ahead of the Digital Signature of an RSA '
                                                    'Signature option (RFC 3971 section 5.2), and the '
                                                    '24-octet Match-Prefix Part and Match Report and '
                                                    '32-octet Use-Prefix Part of a Router Renumbering '
                                                    'message (RFC 2894 sections 3.2 and 3.3)'),
    'pcapkit/protocols/internet/icmpv6/schema.py': ((6, 12, 16, 20), 'an IPv6 address is 16 octets, '
                                                  'the fixed part of an MLDv2 multicast address '
                                                  'record 20 (RFC 9777 section 5.2), ND option field '
                                                  'sizes and an RA flag bit (RFC 4861 section 4)'),
    'pcapkit/protocols/internet/igmp/protocol.py': ((12,), "the minimum overall length (RFC 3376 "
                                           "section 7.1) at which a Membership Query carries "
                                           "IGMPv3's source-list extension rather than being "
                                           "IGMPv1/v2; unrelated to AH_HEADER_LEN, "
                                           "TCP_DATA_OFFSET_OCTET or GENERIC_BLOCK_MINIMUM, "
                                           "which happen to share the value"),
    'pcapkit/protocols/internet/ipv4/protocol.py': ((6, 9, 12), 'IPv4 option counts and sizes, and '
                                                   'the offset of the Flags field'),
    'pcapkit/protocols/internet/ipv4/schema.py': ((6, 16), 'the ECN and option-function '
                                                'bit-field offsets'),
    'pcapkit/protocols/internet/ipv6/protocol.py': ((16, 32), 'a hex base, an IPv6 address size, '
                                                   "and an option type's change bit"),
    'pcapkit/protocols/internet/ipv6/schema.py': ((12, 20), 'the 20-bit Flow Label from bit 12 '
                                                'of the first 32 bits'),
    'pcapkit/protocols/internet/ipv6_ext/protocol.py': ((6,), 'the IP version number'),
    'pcapkit/protocols/internet/ipv6_ext/schema.py': ((16,), 'an MPL Seed-ID of 16 octets'),
    'pcapkit/protocols/internet/ipv6_opts/protocol.py': ((6, 16, 32),
                                                'IPv6-Opts option fields, widths and sizes'),
    'pcapkit/protocols/internet/ipv6_opts/schema.py': ((6, 16, 20), 'IPv6-Opts option field sizes '
                                                      'and bit-fields'),
    'pcapkit/protocols/internet/ipv6_route/mimic.py': ((16,), 'an IPv6 address is 16 octets'),
    'pcapkit/protocols/internet/ipv6_route/protocol.py': ((6, 16, 32), 'Routing header address sizes, '
                                                         'the SRH O-flag and the longest SRH HMAC '
                                                         '(RFC 8754 section 2.1.2)'),
    'pcapkit/protocols/internet/ipv6_route/schema.py': ((6, 16, 20), 'an IPv6 address is 16 '
                                                       'octets; a 20-bit reserved bit-field; the '
                                                       'fixed octets of an SRH HMAC TLV'),
    'pcapkit/protocols/internet/ipx/protocol.py': ((12,), 'an IPX address is 12 octets'),
    'pcapkit/protocols/internet/ipx/schema.py': ((12,), 'an IPX address is 12 octets'),
    'pcapkit/protocols/internet/mh/protocol.py': ((6, 16, 20, 24, 32),
                                         'Mobility Header option fields and sizes'),
    'pcapkit/protocols/internet/mh/schema.py': ((6, 9, 12, 16, 20, 24, 32),
                                                'Mobility Header option fields, sizes and bit-fields'),
    'pcapkit/protocols/internet/shim6/const.py': ((6,), 'the I2bis message Type (RFC 5533 section 5.9)'),
    'pcapkit/protocols/internet/shim6/protocol.py': ((6, 40),
                                                    'Shim6 field offsets and sizes, the IP version a '
                                                    'Shim6 header is read over, and the shift to the '
                                                    'top 7 bits of a 47-bit context tag'),
    'pcapkit/protocols/link/arp/protocol.py': ((6, 9, 16, 28), 'address sizes, InARP operation codes, '
                                      'and the 28-octet IPv4 ARP length'),
    'pcapkit/protocols/link/eap/mimic.py': ((32,), 'the space opening the printable ASCII '
                                           'Wireshark holds an Identity to'),
    'pcapkit/protocols/link/ethernet/schema.py': ((6,), 'a MAC address is 6 octets'),
    'pcapkit/protocols/link/ieee802_11/protocol.py': ((6, 9, 12, 16, 32), 'a 6-octet MAC address, '
                                                     'Frame Control bit offsets, a 16-octet PMKID or '
                                                     'MCS set, and the 32-octet SSID ceiling '
                                                     '(IEEE 802.11-2020 section 9.4.2)'),
    'pcapkit/protocols/link/ieee802_11/schema.py': ((6, 9), 'a MAC address is 6 octets, and '
                                                    'the From DS bit offset of Frame Control'),
    'pcapkit/protocols/link/l2f/const.py': ((16,), 'the MD5 digest an L2F_OPEN on MID 0 carries '
                                           '(RFC 2341 Section 4.4.3)'),
    'pcapkit/protocols/link/l2f/protocol.py': ((9, 16), 'the 9-octet L2F header without its '
                                              'optional fields, its 16-octet longest, and the '
                                              '16-bit CLID'),
    'pcapkit/protocols/link/l2f/schema.py': ((9, 12), 'the 9-octet L2F header without its '
                                            'optional fields, and the C bit offset'),
    'pcapkit/protocols/link/l2tp/protocol.py': ((9,), 'the version nibble of a checksummed '
                                               'L2F packet (RFC 2341 Section 4.2.2)'),
    'pcapkit/protocols/link/l2tp/schema.py': ((6, 12), 'an L2TP header field offset, and the '
                                             'version bit-field'),
    'pcapkit/protocols/link/l2tpv2/protocol.py': ((6, 12, 16), 'L2TPv2 header flags, widths and length'),
    'pcapkit/protocols/link/l2tpv3/const.py': ((12,), 'the 12-octet L2TPv3 control message header '
                                             '(RFC 3931 Section 3.2.1)'),
    'pcapkit/protocols/link/l2tpv3/protocol.py': ((6, 20), 'IP version 6 of the enclosing layer, and '
                                                'the 20-octet longest L2TPv3 header'),
    'pcapkit/protocols/link/l2tpv3/schema.py': ((6, 12, 24), 'L2TPv3 bit-field offsets and widths'),
    'pcapkit/protocols/link/linux_sll1/protocol.py': ((65535,), "the max value of LINUX_SLL's own "
                                            '2-octet link_addr_length field, not an IP total '
                                            'length'),
    'pcapkit/protocols/link/llc/protocol.py': ((12, 16), 'the masks of the supervisory function '
                                          'bits and the U-format P/F bit of the LLC control '
                                          'field'),
    'pcapkit/protocols/link/loopback/protocol.py': ((24, 28), 'the BSD loopback address families of IPv6 '
                                           '(NetBSD and OpenBSD 24, FreeBSD 28)'),
    'pcapkit/protocols/link/mpls/schema.py': ((20, 24), 'the 20-bit Label of a label stack entry, and '
                                          'the bit offsets of its TC and TTL (RFC 3032 Section 2.1)'),
    'pcapkit/protocols/link/netlink/protocol.py': ((16,), 'the nlmsghdr fixed header length (16 '
                                          'octets), not a PCAP record header'),
    'pcapkit/protocols/link/ppp/const.py': ((6,), 'the PPP option Lengths of six octets: the least of '
                                           'an OUI or Vendor-Specific option, and Microsoft PPC, '
                                           'LZS-DCP, BACP Favored-Peer, ATCP AppleTalk-Address and '
                                           'Default-Router-Address, and IPXCP IPX-Network-Number '
                                           '(RFC 1962 Section 4.1, RFC 1968 Section 4.1, RFC 2153 '
                                           'Section 2.1, RFC 2118 Section 2, RFC 1967 Section 4, '
                                           'RFC 2125 Section 4.1, RFC 1378 Sections 3.1 and 3.7, '
                                           'RFC 1552 Section 3.1), and the 3GPP2 VSNCP IPv4 Default '
                                           'Router Address Wireshark checks at 6; and the 3GPP2 VSNCP '
                                           'option types 6 and 9, Error Code and Address Allocation '
                                           'Cause, typed by number'),
    'pcapkit/protocols/link/ppp/mimic.py': ((6, 9), 'the PPP option Lengths of six octets: the least of '
                                           'an OUI or Vendor-Specific option, and Microsoft PPC, '
                                           'LZS-DCP, BACP Favored-Peer, ATCP AppleTalk-Address and '
                                           'Default-Router-Address, and IPXCP IPX-Network-Number '
                                           '(RFC 1962 Section 4.1, RFC 1968 Section 4.1, RFC 2153 '
                                           'Section 2.1, RFC 2118 Section 2, RFC 1967 Section 4, '
                                           'RFC 2125 Section 4.1, RFC 1378 Sections 3.1 and 3.7, '
                                           'RFC 1552 Section 3.1), and the 3GPP2 VSNCP IPv4 Default '
                                           'Router Address Wireshark checks at 6; and the 3GPP2 VSNCP '
                                           'option types 6 and 9, Error Code and Address Allocation '
                                           'Cause, typed by number'),
    'pcapkit/protocols/link/ppp/protocol.py': ((6, 12, 16, 24), 'the width of an uncompressed PPP '
                                              'Protocol field, and the Multilink reserved and sequence '
                                              'number widths (RFC 1990 Section 3)'),
    'pcapkit/protocols/link/ppp/schema.py': ((6, 12, 16, 24), 'the bit offset and width of a PPP control '
                                            'packet Length, and the Multilink bit-field offsets and '
                                            'widths (RFC 1990 Section 3)'),
    'pcapkit/protocols/link/pppoe/protocol.py': ((6,), 'the PPPoE header length (RFC 2516 Section 4)'),
    'pcapkit/protocols/link/radiotap/protocol.py': ((65535,), "the max value of radiotap's own "
                                           '2-octet it_len field, not an IP total length'),
    'pcapkit/protocols/link/vlan/schema.py': ((12,), 'the 12-bit VLAN identifier'),
    'pcapkit/protocols/misc/pcapng/const.py': ((9,), 'an epb_flags bit offset'),
    'pcapkit/protocols/misc/pcapng/protocol.py': ((65535,), 'a 16-bit mask'),
    'pcapkit/protocols/misc/pcapng/schema.py': ((65535,), 'a 16-bit field default'),
    'pcapkit/protocols/transport/dccp/const.py': ((6,), 'the DCCP option Lengths RFC 4340 and RFC '
                                                  '4342 fix (#3318, #3335)'),
    'pcapkit/protocols/transport/dccp/protocol.py':((6, 65535), 'DCCP option lengths, the 2-bit shift of '
                                            'an Ack Vector state, and the largest 2-octet '
                                            'Elapsed Time'),
    'pcapkit/protocols/transport/dccp/schema.py': ((6,), 'a 48-bit DCCP sequence or '
                                                   'acknowledgement number, and a Timestamp Echo '
                                                   'option without its Elapsed Time'),
    'pcapkit/protocols/transport/sctp/mimic.py': ((16,), 'the fixed part of a SACK chunk, 16 octets '
                                                 '(RFC 9260 section 3.3.4)'),
    'pcapkit/protocols/transport/sctp/protocol.py': ((12, 16, 20), 'SCTP chunk and parameter sizes'),
    'pcapkit/protocols/transport/sctp/schema.py': ((6, 16, 20), 'SCTP chunk and parameter sizes, '
                                                  'and a flag bit'),
    'pcapkit/protocols/transport/tcp/protocol.py': ((6, 16, 24, 32, 40, 65535), 'TCP and MPTCP option sizes, '
                                           'the 40 octets of options a Data Offset leaves (#3801), '
                                           'and the 16-bit window and MSS defaults'),
    'pcapkit/protocols/transport/tcp/schema.py': ((6, 16, 28), 'TCP and MPTCP option sizes, and '
                                                 'the MP_ADD_ADDR lengths'),
    'pcapkit/protocols/transport/udp/const.py': ((6, 12), 'the UDP option Lengths RFC 9868 section 11 '
                                                 'fixes (#4332)'),
    'pcapkit/protocols/transport/udp/protocol.py': ((6, 65535), 'the 16-bit Extended Length of a UDP option, and '
                                                    'the surplus area length the OCS covers (#4332), and '
                                                    'the APC, REQ and RES Length (#4437)'),
    'pcapkit/toolkit/dpkt.py': ((12,), 'the SCTP common header length (RFC 9260 section 3.1)'),
    'pcapkit/toolkit/mimic.py': ((6, 9), 'SCTP chunk types Scapy has a class for (#3230)'),
    'pcapkit/toolkit/pyshark.py': ((6, 9, 20, 24, 28), 'Wireshark encapsulation numbers mapped '
                                   'to link types'),
}

#: Values equal to one of the homes' but meaning something else, so left where
#: they are rather than read from a home: the module, the name and the value.
#: ``0xFFFF_FFFF`` is the largest 32-bit captured length in the Scapy engine,
#: and the mask a PCAP record field is truncated to in the dumper.
DISTINCT = (
    ('pcapkit.foundation.engines.scapy', '_CAPLEN_MAX', 0xFFFF_FFFF),
    ('pcapkit.dumpkit.pcap', '_UINT32_MASK', 0xFFFF_FFFF),
)


def _sources() -> 'list[pathlib.Path]':
    """Every module the rule governs: all of :mod:`pcapkit` but the generated trees."""
    skip = (PACKAGE / 'vendor', PACKAGE / 'const')
    return sorted(path for path in PACKAGE.rglob('*.py')
                  if not any(base in path.parents for base in skip))


def _rel(path: 'pathlib.Path') -> 'str':
    """The path relative to the repository root, with forward slashes."""
    return path.relative_to(ROOT).as_posix()


def _assigned(tree: 'ast.Module') -> 'set[str]':
    """Names assigned at module level, or at the top level of a class body."""
    names = set()  # type: set[str]
    bodies = [tree.body] + [node.body for node in tree.body if isinstance(node, ast.ClassDef)]
    for body in bodies:
        for node in body:
            targets = []  # type: list[ast.expr]
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                targets = [node.target]
            names.update(target.id for target in targets if isinstance(target, ast.Name))
    return names


def _swept_values() -> 'set[int]':
    """Every homed scalar value, a table's values each, less the distinctive ones."""
    values = set()  # type: set[int]
    for _, _, value in HOMES:
        for scalar in (value.values() if isinstance(value, dict) else (value,)):
            if type(scalar) is int and scalar not in DISTINCTIVE:
                values.add(scalar)
    return values


def _segment(text: 'str', node: 'ast.AST') -> 'str':
    """The source of ``node``, on one line."""
    return ' '.join((ast.get_source_segment(text, node) or '').split())


#: Nodes a constant may sit inside without changing what it means: the
#: expression that holds the container names it (see :func:`_context`).
_CONTAINERS = (ast.Tuple, ast.List, ast.Set, ast.Starred, ast.UnaryOp, ast.keyword)

#: Statements with a body, too long to name a constant by.
_COMPOUND = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.For, ast.AsyncFor,
             ast.While, ast.If, ast.With, ast.AsyncWith, ast.Try)


def _parents(tree: 'ast.AST') -> 'dict[int, ast.AST]':
    """``id`` of every node mapped to its parent."""
    return {id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}


def _home_sites(rel: 'str', tree: 'ast.Module') -> 'set[int]':
    """``id`` of every constant in a home's own definition in ``rel``: its value and table."""
    names = {name for module, name, _ in HOMES if module.replace('.', '/') + '.py' == rel}
    sites = set()  # type: set[int]
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        else:
            continue
        if any(isinstance(target, ast.Name) and target.id in names for target in targets):
            sites.update(id(sub) for sub in ast.walk(node.value))
    return sites


def _default_of(arguments: 'ast.arguments', operand: 'ast.expr') -> 'str':
    """The parameter whose default is ``operand``."""
    positional = [*getattr(arguments, 'posonlyargs', []), *arguments.args]
    pairs = list(zip(positional[len(positional) - len(arguments.defaults):], arguments.defaults))
    pairs += list(zip(arguments.kwonlyargs, arguments.kw_defaults))
    return next(arg.arg for arg, default in pairs if default is operand)


def _context(text: 'str', operand: 'ast.Constant', parents: 'dict[int, ast.AST]') -> 'str':
    """How :data:`NOT_A_COPY` names the expression ``operand`` sits in.

    The constant is named by the nearest node holding it that is not a mere
    container (a tuple, list, set, starred or unary operand, or a keyword) --
    unless that is a statement with a body, when the container names it. A call
    is named by its callee and the one argument, ``f(name=value)``, so that a
    multi-line call keeps a short key; a default by its function and parameter,
    ``def f(name=value)``; a dictionary entry by its pair, ``{key: value}``; a
    subscript or slice bound by the whole subscript; anything else by its source.

    """
    child, node = operand, parents[id(operand)]  # type: ast.AST, ast.AST
    while isinstance(node, _CONTAINERS) and not isinstance(parents.get(id(node)), _COMPOUND):
        child, node = node, parents[id(node)]
    if sys.version_info < (3, 9) and isinstance(node, ast.Index):  # an ast.Index wraps the subscript
        child, node = node, parents[id(node)]  # pragma: no cover
    if isinstance(node, ast.Slice):
        child, node = node, parents[id(node)]
    if isinstance(node, ast.Call):
        if isinstance(child, ast.keyword):
            return f'{_segment(text, node.func)}({child.arg}={operand.value})'
        return f'{_segment(text, node.func)}({operand.value})'
    if isinstance(node, ast.arguments):
        function = parents[id(node)]
        name = getattr(function, 'name', 'lambda')
        return f'def {name}({_default_of(node, child)}={operand.value})'
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if child is key or child is value:
                return f'{{{_segment(text, key) if key else "**"}: {_segment(text, value)}}}'
    if isinstance(node, (ast.Compare, ast.BinOp)):
        # hex spellings are named by value, as the scan compares them
        return _segment(text, node).replace('0x0000000C', '12').replace('0xFFFF', '65535')
    if isinstance(node, _COMPOUND):
        return _segment(text, child)
    return _segment(text, node)


#: Value helpers and the keyword each takes a field width by, in bits or octets (#2614,
#: #2594).
_WIDTHS = {'_make_uint': 'bits', '_make_sint': 'bits', '_make_index': 'bits', '_make_pack': 'size',
           '_read_uint': 'size', '_make_octets': 'size', '_read_float_code': 'bits',
           '_make_float_code': 'bits', '_make_count': 'bits'}


def _field_widths(tree: 'ast.Module') -> 'set[int]':
    """``id`` of every constant given as a width to a :data:`_WIDTHS` helper, or
    declared as ``__proto_bits__``, the width of the field a registry's keys are
    read from (#3777).

    A field's own width, not a copy of a homed constant that shares its value.

    """
    exempt = set()  # type: set[int]
    for node in ast.walk(tree):
        callee = getattr(getattr(node, 'func', None), 'attr', None)
        if isinstance(node, ast.Call) and callee in _WIDTHS:
            exempt.update(id(keyword.value) for keyword in node.keywords
                          if keyword.arg == _WIDTHS[callee]
                          and isinstance(keyword.value, ast.Constant))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(getattr(target, 'id', None) == '__proto_bits__' for target in targets):
                exempt.add(id(node.value))
    return exempt


def _sweep() -> 'list[tuple[str, int, int, str]]':
    """Every homed value in :data:`SWEPT`: module, value, line, expression.

    A value is swept wherever it is spelled -- an operand, a call argument, a
    subscript, a default, a returned value, an element of a tuple or a table,
    a branch of a conditional, or an assignment at any level, which is how a
    renamed copy (``_TCP_HDR = 20``) would read. Only the homes' own
    definitions, their tables included, and the widths :func:`_field_widths`
    finds are not hits.

    """
    values = _swept_values()
    hits = []  # type: list[tuple[str, int, int, str]]
    for tree_root in SWEPT:
        for path in sorted((ROOT / tree_root).rglob('*.py')):
            rel = _rel(path)
            text = path.read_text(encoding='utf-8')
            tree = ast.parse(text)
            parents = _parents(tree)
            sites = _home_sites(rel, tree) | _field_widths(tree) | _in_annotations(tree)
            for node in ast.walk(tree):
                if (isinstance(node, ast.Constant) and type(node.value) is int
                        and node.value in values and id(node) not in sites):
                    hits.append((rel, node.value, node.lineno, _context(text, node, parents)))
    return hits


def _in_annotations(tree: 'ast.Module') -> 'set[int]':
    """``id`` of every node inside an annotation, which is never evaluated (#4493)."""
    exempt = set()  # type: set[int]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            anns = [arg.annotation for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                               args.vararg, args.kwarg) if arg is not None]
            anns.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            anns = [node.annotation]
        else:
            continue
        exempt.update(id(sub) for ann in anns if ann is not None for sub in ast.walk(ann))
    return exempt


def _time_ns_divisor(tree: 'ast.Module') -> 'set[int]':
    """``id`` of every constant that divides a :func:`time.time_ns` reading."""
    exempt = set()  # type: set[int]
    for node in ast.walk(tree):
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
                and isinstance(node.right, ast.Constant)
                and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == 'time_ns' for call in ast.walk(node.left))):
            exempt.add(id(node.right))
    return exempt


class TestHomes(unittest.TestCase):
    """Each constant is defined in its home, with its RFC or format value."""

    def test_value(self) -> 'None':
        for module, name, value in HOMES:
            with self.subTest(module=module, name=name):
                home = importlib.import_module(module)
                self.assertTrue(hasattr(home, name), f'{module} defines no {name}')
                self.assertEqual(getattr(home, name), value)

    def test_defined_not_imported(self) -> 'None':
        for module, name, _ in HOMES:
            with self.subTest(module=module, name=name):
                path = ROOT / (module.replace('.', '/') + '.py')
                self.assertIn(name, _assigned(ast.parse(path.read_text(encoding='utf-8'))))


class TestOneDefinition(unittest.TestCase):
    """No module but the home defines the name or spells the literal."""

    def test_no_second_definition(self) -> 'None':
        homes = {name: module.replace('.', '/') + '.py' for module, name, _ in HOMES}
        offenders = []  # type: list[str]
        for path in _sources():
            assigned = _assigned(ast.parse(path.read_text(encoding='utf-8')))
            for name, home in homes.items():
                # NOTE: the engines' ``MAGIC_NUMBER`` is their dispatch contract
                # and is built from the home; the literal check covers it.
                if name == 'MAGIC_NUMBER' and _rel(path).startswith('pcapkit/foundation/engines/'):
                    continue
                if name in assigned and _rel(path) != home:
                    offenders.append(f'{_rel(path)}: {name}')
        self.assertEqual(offenders, [])

    def test_old_names_gone(self) -> 'None':
        for rel, name in OLD_NAMES:
            with self.subTest(module=rel, name=name):
                tree = ast.parse((ROOT / rel).read_text(encoding='utf-8'))
                self.assertNotIn(name, _assigned(tree))

    def test_literals_at_home(self) -> 'None':
        offenders = []  # type: list[str]
        for path in _sources():
            tree = ast.parse(path.read_text(encoding='utf-8'))
            exempt = _time_ns_divisor(tree) | _in_annotations(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Constant) or isinstance(node.value, bool):
                    continue
                if not isinstance(node.value, (bytes, int)) or node.value not in LITERALS:
                    continue
                allowed = LITERALS[node.value]
                allowed = (allowed,) if isinstance(allowed, str) or allowed is None else allowed
                if _rel(path) not in allowed and id(node) not in exempt:
                    offenders.append(f'{_rel(path)}:{node.lineno}: {node.value!r}')
        self.assertEqual(offenders, [])


class TestReaders(unittest.TestCase):
    """Each reader imports the constant from its home."""

    def test_imports_home(self) -> 'None':
        for rel, module, name in READERS:
            with self.subTest(reader=rel, name=name):
                tree = ast.parse((ROOT / rel).read_text(encoding='utf-8'))
                imported = {alias.name for node in ast.walk(tree)
                            if isinstance(node, ast.ImportFrom) and node.module == module
                            for alias in node.names}
                self.assertIn(name, imported, f'{rel} does not import {name} from {module}')

    def test_imported_name_is_read(self) -> 'None':
        # NOTE: an import left behind by a reader that spelled the value out
        # again would still pass :meth:`test_imports_home`.
        for rel, module, name in READERS:
            with self.subTest(reader=rel, name=name):
                tree = ast.parse((ROOT / rel).read_text(encoding='utf-8'))
                bound = {alias.asname or alias.name for node in ast.walk(tree)
                         if isinstance(node, ast.ImportFrom) and node.module == module
                         for alias in node.names if alias.name == name}
                loads = [node for node in ast.walk(tree) if isinstance(node, ast.Name)
                         and node.id in bound and isinstance(node.ctx, ast.Load)]
                self.assertTrue(loads, f'{rel} never reads {name}')

    def test_attribute_readers(self) -> 'None':
        for rel, module, name in ATTRIBUTE_READERS:
            with self.subTest(reader=rel, name=name):
                tree = ast.parse((ROOT / rel).read_text(encoding='utf-8'))
                package, _, leaf = module.rpartition('.')
                aliases = {alias.asname or alias.name for node in ast.walk(tree)
                           if isinstance(node, ast.ImportFrom) and node.module == package
                           for alias in node.names if alias.name == leaf}
                self.assertTrue(aliases, f'{rel} does not import {module}')
                loads = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute)
                         and node.attr == name and isinstance(node.value, ast.Name)
                         and node.value.id in aliases and isinstance(node.ctx, ast.Load)]
                self.assertTrue(loads, f'{rel} never reads {module}.{name}')

    def test_pypcapfile_binds_none(self) -> 'None':
        # The homed names it reads (#1739): reading them through
        # ``pcapkit.toolkit.pypcapfile`` would be a re-export, which
        # ruling 1 on #1726 rules out, so the module reaches them as
        # module attributes.
        pypcapfile = importlib.import_module('pcapkit.toolkit.pypcapfile')
        for name in ('TCP_MIN_HEADER_LEN', 'IPV4_HEADER_LEN', 'IPV6_HEADER_LEN', 'AH_HEADER_LEN'):
            with self.subTest(name=name):
                self.assertFalse(hasattr(pypcapfile, name))

    def test_engine_tables_gone(self) -> 'None':
        engine = importlib.import_module('pcapkit.foundation.engines.pcapng').PCAPNG
        for name in ('BLOCK_MINIMUM', 'BYTE_ORDER_MAGIC'):
            with self.subTest(name=name):
                self.assertNotIn(name, vars(engine))

    def test_engine_magic_from_home(self) -> 'None':
        pcap = importlib.import_module('pcapkit.foundation.engines.pcap').PCAP
        pcapng = importlib.import_module('pcapkit.foundation.engines.pcapng').PCAPNG
        magic = importlib.import_module('pcapkit.corekit.const.capture').MAGIC_NUMBER
        self.assertEqual(pcap.MAGIC_NUMBER, tuple(magic))
        self.assertEqual(pcapng.MAGIC_NUMBER, (b'\x0a\x0d\x0d\x0a',))


class TestNotReinlined(unittest.TestCase):
    """No module spells a homed value again where the name belongs."""

    def test_sweep(self) -> 'None':
        offenders = []  # type: list[str]
        seen_copy = set()  # type: set[tuple[str, str]]
        seen_unrelated = set()  # type: set[tuple[str, int]]
        for rel, value, lineno, context in _sweep():
            if (rel, context) in NOT_A_COPY:
                seen_copy.add((rel, context))
            elif value in UNRELATED.get(rel, ((), ''))[0]:
                seen_unrelated.add((rel, value))
            else:
                offenders.append(f'{rel}:{lineno}: {context} (a copy of a homed constant?)')
        self.assertEqual(offenders, [])
        # an entry that matches nothing is stale, and would hide a copy that
        # took its place
        self.assertEqual(sorted(set(NOT_A_COPY) - seen_copy), [])
        listed = {(rel, value) for rel, (values, _) in UNRELATED.items() for value in values}
        self.assertEqual(sorted(listed - seen_unrelated), [])

    def test_every_entry_has_a_reason(self) -> 'None':
        reasons = list(NOT_A_COPY.values()) + [reason for _, reason in UNRELATED.values()]
        self.assertTrue(all(reason.strip() for reason in reasons))

    def test_the_tables_are_sorted(self) -> 'None':
        # Sorted by module, so that entries for unrelated modules land apart
        # rather than at a shared tail (#2615).
        for name, table in (('NOT_A_COPY', NOT_A_COPY), ('UNRELATED', UNRELATED)):
            with self.subTest(table=name):
                self.assertEqual(list(table), sorted(table))

    def test_distinct_values_stay_apart(self) -> 'None':
        homes = {name for _, name, _ in HOMES}
        for module, name, value in DISTINCT:
            with self.subTest(module=module, name=name):
                self.assertEqual(getattr(importlib.import_module(module), name), value)
                self.assertNotIn(name, homes)


if __name__ == '__main__':
    unittest.main()
