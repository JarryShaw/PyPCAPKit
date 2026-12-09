# -*- coding: utf-8 -*-
"""A TLS extension body whose leading vector's length disagrees with it warns on a parse and is
refused on a construction, unset and under ``wireshark``.

GitHub issue #3490. A vector's length is the octets it holds (RFC 9846 section 3.4), so the length
of the vector an ``extension_data`` structure's leading fixed fields lead to is cut by a body too
short for it, runs past one too short for the vector, or leaves octets after a vector ending the
structure: ``ServerNameList`` (RFC 6066 section 3), ``NamedGroupList`` (RFC 9846 section 4.3.7),
``ECPointFormatList`` (RFC 8422 section 5.1.2), ``SignatureSchemeList`` (RFC 9846 section 4.3.3),
``ProtocolNameList`` (RFC 7301 section 3.1), ``SignedCertificateTimestampList`` (RFC 6962 section
3.3), ``CertificateCompressionAlgorithms`` (RFC 8879 section 3), a ``ClientHello``'s
``SupportedVersions`` (RFC 9846 section 4.3.1), ``Cookie`` (RFC 9846 section 4.3.2),
``PskKeyExchangeModes`` (RFC 9846 section 4.3.9), a ``ClientHello``'s ``client_shares`` and a
``ServerHello``'s ``key_exchange`` (RFC 9846 section 4.3.8), ``OfferedPsks``'s ``identities`` (RFC
9846 section 4.3.11), ``ECHEncryptedExtensions`` (RFC 9849 section 4), ``RenegotiationInfo`` (RFC
5746 section 3.2) and a DTLS ``ConnectionId`` (RFC 9146 section 3). Each is kept as its octets.

Unset, each warns on a parse, rebuilds byte-exactly, and is refused on a construction. ``dpkt``
reads and builds each silently, as ``parse_extensions`` keeps every body raw. Wireshark 5.0.0's
``epan/dissectors/packet-tls-utils.c``, confirmed with tshark 5.0.0:

* ``ssl_add_vector`` flags a length the body cuts or runs past, "No more room for vector of length
  N" or "Vector length N is too large, truncating it to M", and ``ssl_end_vector`` the octets after
  the vector, "N trailing bytes were unprocessed", so ``wireshark`` is as unset (#3316); so it is for
  ``status_request_v2``, a ``ServerHello``'s ``supported_groups`` and a TLS ``connection_id``,
  which only it reads;
* ``ssl_dissect_hnd_hello_ext_ec_point_formats`` and ``ssl_dissect_hnd_hello_ext_connection_id``
  read the length and the vector after it unbounded by the body, flagged as "Dissector processed too
  much data" where they stay inside the extension list, and throwing, ``Malformed Packet``, where
  they run past it, which is refused there alone (#3296).

Scapy 2.8.0 reads each such length on silently, keeping the octets after the vector as the
extension's payload, but for a list of two-octet items (``_PAIRED``) where it reads an odd number of
octets, the fewer of the length and the octets left: ``Field.getfield`` (``scapy/fields.py``) then
reads half an item, so ``_TLSMsgListField.m2i`` (``scapy/layers/tls/record.py``) keeps the hello and
the messages after it as one ``Raw``, and ``scapy`` refuses it. ``key_share`` and
``pre_shared_key`` bodies Scapy fails on are #3442's. A type TLS 1.3 does not list in its message,
as a ``ServerHello``'s ``application_layer_protocol_negotiation``, reports that too unset (#3528). A
DTLS record under ``dpkt`` or ``scapy`` reads as unset, as neither dissects DTLS. Where Scapy is
installed, it reads each case as the mimic does, on the release CI pins alone (#3404). Every octet
string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import logging
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site, pure Python.
__tier__ = 'LATEST'

HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The ``random`` of a ``HelloRetryRequest`` (RFC 9846 section 4.2.3).
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')


def vec(data: bytes, width: int = 2) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body)


def handshake(msg_type: int, body: bytes) -> bytes:
    """A handshake message of ``msg_type``."""
    return bytes([msg_type]) + len(body).to_bytes(3, 'big') + body


def tls_record(*messages: bytes) -> bytes:
    """A TLS 1.2 ``handshake`` record of ``messages``."""
    return b'\x16\x03\x03' + vec(b''.join(messages))


#: A ``supported_versions`` offering TLS 1.3, and one selecting it (RFC 9846 section 4.3.1).
OFFER = ext(43, vec(b'\x03\x04', 1))
SELECT = ext(43, b'\x03\x04')
#: An ``application_layer_protocol_negotiation`` naming ``h2`` (RFC 7301 section 3.1).
ALPN = ext(16, vec(vec(b'h2', 1)))
#: An empty ``EncryptedExtensions``, and a record of it.
ENCRYPTED = handshake(8, vec(b''))
LATER = tls_record(ENCRYPTED)


def hello(message: str, *extensions: bytes) -> bytes:
    """A ``message`` carrying ``extensions``: a ``ClientHello`` offering TLS_AES_128_GCM_SHA256
    (RFC 9846 section 4.2.2), a ``ServerHello`` or ``HelloRetryRequest`` of it (RFC 9846 section
    4.2.3), or an ``EncryptedExtensions`` (RFC 9846 section 4.4.1)."""
    body = b''.join(extensions)
    if message == 'ClientHello':
        return handshake(1, b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                         + vec(body))
    if message == 'EncryptedExtensions':
        return handshake(8, vec(body))
    random = HRR_RANDOM if message == 'HelloRetryRequest' else bytes(range(32, 64))
    return handshake(2, b'\x03\x03' + random + vec(b'', 1) + b'\x13\x01\x00' + vec(body))


#: The extensions each message carries besides the one under test, by message: the first
#: whose type differs from that one's.
COMPANIONS = {
    'ClientHello': (OFFER, ext(21, b'\x00\x00')),
    'ServerHello': (SELECT, ALPN),
    'HelloRetryRequest': (SELECT, ext(44, vec(b'\x01'))),
    'EncryptedExtensions': (ALPN, ext(10, vec(b'\x00\x1d'))),
}


def carrying(message: str, extension: bytes, *, last: bool) -> bytes:
    """``message`` carrying ``extension``, last in its list or before a companion."""
    other = next(item for item in COMPANIONS[message] if item[:2] != extension[:2])
    if message == 'ClientHello' and extension[:2] != b'\x00\x2b':
        return hello(message, OFFER, extension) if last else hello(message, extension, OFFER, COMPANIONS[message][1])
    return hello(message, other, extension) if last else hello(message, extension, other)


#: An X25519 ``KeyShareEntry`` (RFC 7748 section 6.1).
X25519 = b'\x00\x1d' + vec(bytes(range(32)))
#: An ``ECHConfig`` of version ``0xFE0D`` (RFC 9849 section 4): an X25519 key, one suite,
#: ``example.com``, no extensions.
ECHCONFIG = b'\xfe\x0d' + vec(b'\x01\x00\x20' + vec(bytes(range(32))) + vec(b'\x00\x01\x00\x01') + b'\x00'
                              + vec(b'example.com', 1) + vec(b''))
#: An ``OfferedPsks`` of one identity and one binder (RFC 9846 section 4.3.11).
OFFERED = vec(vec(b'id') + bytes(4)) + vec(vec(bytes(32), 1))

#: Each well-formed structure opening with a vector, by case: the message, the type, the body, the
#: vector named, and its length's width.
LISTS = {
    'ClientHello, server_name': ('ClientHello', 0, vec(b'\x00' + vec(b'abc')), 'server_name_list', 2),
    'ClientHello, supported_groups': ('ClientHello', 10, vec(b'\x00\x1d\x00\x17'), 'named_group_list', 2),
    'EncryptedExtensions, supported_groups': ('EncryptedExtensions', 10, vec(b'\x00\x1d\x00\x17'),
                                              'named_group_list', 2),
    'ClientHello, ec_point_formats': ('ClientHello', 11, vec(b'\x00', 1), 'ec_point_format_list', 1),
    'ServerHello, ec_point_formats': ('ServerHello', 11, vec(b'\x00', 1), 'ec_point_format_list', 1),
    'ClientHello, signature_algorithms': ('ClientHello', 13, vec(b'\x04\x03\x08\x04'),
                                          'supported_signature_algorithms', 2),
    'ClientHello, alpn': ('ClientHello', 16, vec(vec(b'h2', 1)), 'protocol_name_list', 2),
    'ServerHello, alpn': ('ServerHello', 16, vec(vec(b'h2', 1)), 'protocol_name_list', 2),
    'EncryptedExtensions, alpn': ('EncryptedExtensions', 16, vec(vec(b'h2', 1)), 'protocol_name_list', 2),
    'ServerHello, signed_certificate_timestamp': ('ServerHello', 18, vec(vec(b'\x01\x02')), 'sct_list', 2),
    'ClientHello, compress_certificate': ('ClientHello', 27, vec(b'\x00\x01', 1), 'algorithms', 1),
    'ClientHello, supported_versions': ('ClientHello', 43, vec(b'\x03\x04\x03\x03', 1), 'versions', 1),
    'ClientHello, cookie': ('ClientHello', 44, vec(b'\x01\x02'), 'cookie', 2),
    'HelloRetryRequest, cookie': ('HelloRetryRequest', 44, vec(b'\x01\x02'), 'cookie', 2),
    'ClientHello, psk_key_exchange_modes': ('ClientHello', 45, vec(b'\x01', 1), 'ke_modes', 1),
    'ClientHello, key_share': ('ClientHello', 51, vec(X25519), 'client_shares', 2),
    'EncryptedExtensions, encrypted_client_hello': ('EncryptedExtensions', 65037, vec(ECHCONFIG),
                                                    'retry_configs', 2),
    'ClientHello, renegotiation_info': ('ClientHello', 65281, vec(b'', 1), 'renegotiated_connection', 1),
    'ServerHello, renegotiation_info': ('ServerHello', 65281, vec(bytes(range(24)), 1),
                                        'renegotiated_connection', 1),
}


def past(vector: str, length: int, left: int) -> str:
    """The report of ``vector``'s ``length`` running past the ``left`` octets after it."""
    unit = 'octet' if left == 1 else 'octets'
    return f'invalid {vector}: length {length} runs past the {left} {unit} left'


def _cases() -> 'Iterator[tuple[str, tuple[str, int, bytes, str, str, str, Optional[str]]]]':
    """Each case of :data:`CASES`."""
    for name, (message, code, body, vector, width) in LISTS.items():
        size = len(body) - width
        # NOTE: an ec_point_formats length one past its body reads past the list it ends.
        yield f'{name}, a length past the body', (
            message, code, (size + 1).to_bytes(width, 'big') + body[width:],
            past(vector, size + 1, size), 'warn',
            'last' if code == 11 else 'warn', None)
        yield f'{name}, an octet after the vector', (
            message, code, body + b'\x00', f'invalid extension_data: 1 octet after {vector}', 'warn', 'warn', None)
    empty = {
        'ClientHello, empty ec_point_formats': ('ClientHello', 11, 'ec_point_format_list', 'last'),
        'ServerHello, empty ec_point_formats': ('ServerHello', 11, 'ec_point_format_list', 'last'),
        'ClientHello, empty compress_certificate': ('ClientHello', 27, 'algorithms', 'warn'),
        'ClientHello, empty supported_versions': ('ClientHello', 43, 'versions', 'warn'),
        'ClientHello, empty psk_key_exchange_modes': ('ClientHello', 45, 'ke_modes', 'warn'),
        'ClientHello, empty renegotiation_info': ('ClientHello', 65281, 'renegotiated_connection', 'warn'),
        'ServerHello, empty renegotiation_info': ('ServerHello', 65281, 'renegotiated_connection', 'warn'),
        'ClientHello, empty connection_id': ('ClientHello', 54, 'cid', 'last'),
        'ServerHello, empty connection_id': ('ServerHello', 54, 'cid', 'last'),
    }
    for name, (message, code, vector, wireshark) in empty.items():
        yield name, (message, code, b'', f'invalid {vector}: length cut', 'dtls' if code == 54 else 'warn',
                     wireshark, None)
    after = 'invalid extension_data: 1 octet after {}'
    yield from {
        'ClientHello, ec_point_formats past its list': (
            'ClientHello', 11, b'\xff\x00', past('ec_point_format_list', 255, 1), 'warn', 'refuse', None),
        'ClientHello, connection_id past its body': (
            'ClientHello', 54, b'\x05\x01', past('cid', 5, 1), 'dtls', 'last', None),
        'ClientHello, connection_id past its list': (
            'ClientHello', 54, b'\xff\x01', past('cid', 255, 1), 'dtls', 'refuse', None),
        'ClientHello, an octet after connection_id': (
            'ClientHello', 54, b'\x01\x01\x00', after.format('cid'), 'dtls', 'warn', None),
        'ServerHello, key_exchange past its body': (
            'ServerHello', 51, b'\x00\x1d\x00\x21' + bytes(range(32)), past('key_exchange', 33, 32), 'warn',
            'warn', None),
        'ServerHello, 2-octet key_share': (
            'ServerHello', 51, b'\x00\x1d', 'invalid key_exchange: length cut', 'warn', 'warn', 'own'),
        'ServerHello, 3-octet key_share': (
            'ServerHello', 51, b'\x00\x1d\x00', 'invalid key_exchange: length cut', 'warn', 'warn', 'own'),
        'ClientHello, identities past the body': (
            'ClientHello', 41, b'\x00\xff' + OFFERED[2:], past('identities', 255, 43), 'warn', 'warn',
            'own'),
        'ClientHello, supported_groups, an odd length past the body': (
            'ClientHello', 10, b'\x00\x05\x00\x1d\x00', past('named_group_list', 5, 3), 'warn', 'warn',
            'refuse'),
        'ClientHello, supported_groups, a length past an odd body': (
            'ClientHello', 10, b'\x00\x04\x00\x1d\x00', past('named_group_list', 4, 3), 'warn', 'warn',
            'refuse'),
        'ClientHello, supported_groups, an octet after an odd list': (
            'ClientHello', 10, b'\x00\x03\x00\x1d\x00\x00', after.format('named_group_list'), 'warn', 'warn',
            'refuse'),
        'ClientHello, signature_algorithms, an odd length past the body': (
            'ClientHello', 13, b'\x00\x05\x04\x03\x08', past('supported_signature_algorithms', 5, 3), 'warn',
            'warn', 'refuse'),
        'ClientHello, signature_algorithms, an octet after an odd list': (
            'ClientHello', 13, b'\x00\x03\x04\x03\x08\x00', after.format('supported_signature_algorithms'), 'warn',
            'warn', 'refuse'),
        'ClientHello, supported_versions, an odd length past the body': (
            'ClientHello', 43, b'\x05\x03\x04\x03', past('versions', 5, 3), 'warn', 'warn', 'refuse'),
        'ClientHello, supported_versions, an octet after an odd list': (
            'ClientHello', 43, b'\x03\x03\x04\x03\x00', after.format('versions'), 'warn', 'warn', 'refuse'),
        'ServerHello, supported_groups past its body': (
            'ServerHello', 10, b'\x00\x04\x00\x1d', past('named_group_list', 4, 2), None, 'warn', None),
        'ServerHello, supported_groups, an odd length past the body': (
            'ServerHello', 10, b'\x00\x05\x00\x1d\x00', past('named_group_list', 5, 3), None, 'warn',
            'refuse'),
        'ServerHello, an octet after supported_groups': (
            'ServerHello', 10, b'\x00\x02\x00\x1d\x00', after.format('named_group_list'), None, 'warn', None),
        'ClientHello, status_request_v2 past its body': (
            'ClientHello', 17, b'\x00\x09\x01\x00\x04\x00\x00\x00\x00',
            past('certificate_status_req_list', 9, 7), None, 'warn', None),
    }.items()


#: Each body under test, by case: the message, the type, the body, the report, what unset does
#: (``'warn'``; ``'dtls'``, warning in a DTLS record alone; or :data:`None`), what ``wireshark``
#: does (``'warn'``, ``'refuse'``, or ``'last'``, refusing where it ends its list), and what
#: ``scapy`` does (:data:`None`, ``'refuse'``, or ``'own'``, refusing as #3442 has it).
CASES = dict(_cases())


def outcome(value: 'Optional[str]', case: str, last: bool, *, dtls: bool = False) -> 'Optional[str]':
    """What ``value`` does with ``case``: ``'warn'``, ``'refuse'``, or :data:`None` where it reads
    it silently."""
    unset, wireshark, scapy = CASES[case][4:]
    if value in ('dpkt', 'scapy') and dtls:
        value = None
    if value is None:
        return 'warn' if unset == 'warn' or (unset == 'dtls' and dtls) else None
    if value == 'wireshark':
        return 'refuse' if wireshark == 'refuse' or (wireshark == 'last' and last) else 'warn'
    if value == 'scapy':
        return scapy
    return None


def cases() -> 'Iterator[tuple[tuple[str, bool], int, bytes, bool, bytes, str]]':
    """Each case at each place: its name and whether it ends its list, the type, the body, whether
    it ends its list, its record, and the pattern of its report."""
    for name, (message, code, body, report, *_) in CASES.items():
        for last in (True, False):
            wire = tls_record(carrying(message, ext(code, body), last=last))
            yield (name, last), code, body, last, wire, rf'\[Extension {code}\] {re.escape(report)}$'


#: The ``(message, type)`` pairs the ``TLS 1.3`` column of the IANA ExtensionType registry does not
#: list (RFC 9846 section 4.3), in a ``ServerHello`` its companion makes a TLS 1.3 one, which #3528
#: reports unset: Wireshark's ``case`` reads each structure, and ``dpkt`` and Scapy read each on.
UNLISTED = {('ServerHello', 10), ('ServerHello', 16), ('ServerHello', 18)}


def placement(value: 'Optional[str]', message: str, code: int) -> 'Optional[str]':
    """The pattern of the #3528 report of type ``code`` in a TLS ``message`` where ``value``
    reports it, else :data:`None`."""
    if value is not None or (message, code) not in UNLISTED:
        return None
    return rf'\[Extension {code}\] invalid placement: not specified for server_hello in TLS 1\.3$'


#: A TCP segment from port 50000 to 443 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


def dtls_record(tls: bytes) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying the hello of the TLS record ``tls``, as a DTLS one."""
    message = tls[5:]
    msg_type, fields = message[0], b'\xfe\xfd' + message[6:]
    if msg_type == 1:  # a ClientHello's empty cookie (RFC 6347 section 4.2.1)
        fields = fields[:35] + vec(b'', 1) + fields[35:]
    header = bytes([msg_type]) + len(fields).to_bytes(3, 'big') + bytes(5) + len(fields).to_bytes(3, 'big')
    return b'\x16\xfe\xfd' + bytes(8) + vec(header + fields)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def warned() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        return {key: info[key] for key in keys if key in info}

    @staticmethod
    def data(info: 'Any', code: int) -> 'Any':
        """The body of the extension of type ``code`` the message ``info`` holds carries."""
        message, = info.content
        found, = (extension.data for extension in message.body.extensions if int(extension.type) == code)
        return found

    def check(self, proto: 'Any', wire: bytes, code: int, body: bytes, pattern: str, act: 'Optional[str]',
              placed: 'Optional[str]' = None) -> None:
        """``wire`` reads as ``proto`` keeping ``body``, as :func:`outcome` has it ``act`` on it, and
        reports the pattern ``placed`` too where given (#3528)."""
        from pcapkit.utilities.exceptions import ProtocolError

        if act == 'refuse':
            with warned() as messages, self.assertRaisesRegex(ProtocolError, pattern):
                proto(wire, len(wire))
            self.assertEqual(messages, [])
            with mimic(None), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = proto(wire, len(wire))
            with warned() as messages:
                self.assertEqual(proto.from_data(parsed.info).data, wire)
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], pattern)
            with self.assertRaisesRegex(ProtocolError, pattern):
                proto.from_fields(**self.fields(parsed.info))
            return
        with warned() as messages:
            parsed = proto(wire, len(wire))
        self.assertEqual(self.data(parsed.info, code), body)
        self.assertEqual(len(messages), (act == 'warn') + (placed is not None), messages)
        with warned() as rebuilt:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
        self.assertEqual(rebuilt, messages)
        if placed is not None:
            self.assertRegex(messages[-1], placed)
        if act == 'warn' or placed is not None:
            regex = pattern if act == 'warn' else placed
            self.assertRegex(messages[0], regex)
            with self.assertRaisesRegex(ProtocolError, regex):
                proto.from_fields(**self.fields(parsed.info))
        else:
            with reported() as logged:
                self.assertEqual(proto.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(logged, [])


class TlsTests(_Case):
    """Each body in a TLS record, under each value."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for (name, last), code, body, _, wire, pattern in cases():
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                act = outcome(value, name, last)
                if act == 'own':
                    continue
                with self.subTest(case=name, last=last, mimic=value, act=act), mimic(value):
                    self.check(TLS, wire, code, body, pattern, act, placement(value, CASES[name][0], code))

    def test_a_refused_record_after_a_tcp_header_reads_as_raw_from_it_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for (name, last), _, _, _, wire, pattern in cases():
            for value in ('wireshark', 'scapy'):
                if outcome(value, name, last) != 'refuse':
                    continue
                segment = TCP_HEADER + LATER + wire + LATER
                with self.subTest(case=name, last=last, mimic=value), mimic(value), reported() as messages:
                    parsed = TCP(segment, len(segment))
                    self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2:Raw')
                    self.assertIsInstance(parsed.payload.payload, Raw)
                    self.assertEqual(parsed.payload.payload.data, wire + LATER)
                    self.assertRegex(parsed.payload.payload.info.error, pattern)
                    self.assertEqual(TCP.from_data(parsed.info).data, segment)
                self.assertEqual(messages, [])

    def test_a_fresh_construction_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ClientHello, Extension, Handshake, ServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        builds = {
            'ClientHello, supported_groups past its body': (
                10, b'\x00\x05\x00\x1d\x00\x17', 1, 'invalid named_group_list: length 5 runs past the 4 octets left'),
            'ClientHello, an octet after protocol_name_list': (
                16, vec(vec(b'h2', 1)) + b'\x00', 1, 'invalid extension_data: 1 octet after protocol_name_list'),
            'ClientHello, empty ec_point_formats': (11, b'', 1, 'invalid ec_point_format_list: length cut'),
            'ServerHello, 3-octet key_share': (51, b'\x00\x1d\x00', 2, 'invalid key_exchange: length cut'),
        }
        for name, (code, body, msg_type, report) in builds.items():
            for typed in (False, True):
                ext_type = ExtensionType(code) if typed else code
                hs_type = HandshakeType(msg_type) if typed else msg_type
                extension = Extension(type=ext_type, data=body)
                if msg_type == 1:
                    made = ClientHello(version=0x0303, random=bytes(range(32)), session_id=b'', cookie=None,
                                       cipher_suites=(0x1301,), compression_methods=(0,),
                                       extensions=(extension,))  # type: Any
                else:
                    made = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'',
                                       cipher_suite=0x1301, compression_method=0, extensions=(extension,))
                fields = {'content_type': 22, 'version': 0x0303,
                          'content': (Handshake(msg_type=hs_type, length=0, body=made),)}
                for value in (None, 'wireshark'):
                    with self.subTest(case=name, typed=typed, mimic=value), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] {report}$'):
                        TLS.from_fields(**fields)
                with self.subTest(case=name, typed=typed, mimic='dpkt'), mimic('dpkt'), reported() as messages:
                    built = TLS.from_fields(**fields).data
                    self.assertEqual(self.data(TLS(built, len(built)).info, code), body)
                self.assertEqual(messages, [])

    def test_a_well_formed_vector_is_the_control(self) -> None:
        """Of this rule: a placement TLS 1.3 does not list reports that alone (#3528)."""
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (message, code, body, _, _) in LISTS.items():
            wire = tls_record(carrying(message, ext(code, body), last=True))
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                placed = placement(value, message, code)
                with self.subTest(case=name, mimic=value), mimic(value), warned() as messages:
                    parsed = TLS(wire, len(wire))
                    if value is None:
                        self.assertNotIsInstance(self.data(parsed.info, code), bytes)
                    self.assertEqual(TLS.from_data(parsed.info).data, wire)
                    if placed is None:
                        with reported() as logged:
                            self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                        self.assertEqual(logged, [])
                    else:
                        with self.assertRaisesRegex(ProtocolError, placed):
                            TLS.from_fields(**self.fields(parsed.info))
                self.assertEqual(len(messages), 2 * (placed is not None), messages)
                for item in messages:
                    self.assertRegex(item, placed)


class LeadingVectorTests(unittest.TestCase):
    """The vector each structure's leading fixed fields lead to, whose length the body must hold:
    the first of ``_vectors``, whose later ones are #3509's."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_structure(self) -> None:
        """One opening with a field of another kind, as a conditional one, is out of the rule's reach."""
        from pcapkit.protocols.application.ssl import protocol, schema

        expected = {
            schema.NamedGroupList: ('named_group_list', 0, 2, True),
            schema.ECPointFormatList: ('ec_point_format_list', 0, 1, True),
            schema.ConnectionId: ('cid', 0, 1, True),
            schema.KeyShareServerHello: ('key_exchange', 2, 2, True),
            schema.OfferedPsks: ('identities', 0, 2, False),
            schema.RecordSizeLimit: None,
            schema.KeyShareHelloRetryRequest: None,
            schema.CertificateStatusRequest: None,
            schema.Empty: None,
        }
        for layout, lead in expected.items():
            with self.subTest(layout=layout.__name__):
                vectors = protocol._vectors(layout)  # pylint: disable=protected-access
                self.assertEqual(vectors[0] if vectors else None, lead)

    def test_a_nested_structure(self) -> None:
        """A leading structure is read into: one holding no vector puts the rule out of reach, and
        the vector one ends ends the outer structure only where nothing follows it there."""
        from pcapkit.corekit.fields.misc import SchemaField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
        from pcapkit.protocols.application.ssl import protocol, schema
        from pcapkit.protocols.schema import Schema, schema_final

        @schema_final
        class Fixed(Schema):
            """Fixed fields alone."""

            group: 'int' = UInt16Field()
            mode: 'int' = UInt8Field()

        @schema_final
        class Opened(Schema):
            """A structure of fixed fields, then a field."""

            fixed: 'Fixed' = SchemaField(length=3, schema=Fixed)
            tail: 'int' = UInt8Field()

        @schema_final
        class Shared(Schema):
            """A ``KeyShareEntry``, then a field."""

            entry: 'Any' = SchemaField(length=4, schema=schema.KeyShareEntry)
            tail: 'int' = UInt8Field()

        vectors = protocol._vectors  # pylint: disable=protected-access
        self.assertEqual(vectors(Opened), ())
        self.assertEqual(vectors(Shared), (('key_exchange', 2, 2, False),))


class DtlsTests(_Case):
    """A DTLS record reads as unset under ``dpkt`` and ``scapy``, and as ``wireshark`` has it there."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for (name, last), code, body, _, wire, pattern in cases():
            if CASES[name][0] not in ('ClientHello', 'ServerHello'):
                continue
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                act = outcome(value, name, last, dtls=True)
                with self.subTest(case=name, last=last, mimic=value, act=act), mimic(value):
                    self.check(DTLS, dtls_record(wire), code, body, pattern, act)


class _Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads each case as the mimic does, and logs nothing of it."""

    def setUp(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.layers.tls import record  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)
        self.handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(self.handler)
        self.addCleanup(logger.removeHandler, self.handler)
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.DEBUG)

    @staticmethod
    def read(wire: bytes) -> 'list[Any]':
        """The messages Scapy reads from the record ``wire``, a ``HelloRetryRequest`` after a
        ``ClientHello`` offering TLS 1.3, which Scapy then dissects as one."""
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession

        if wire[5] == 2 and wire[11:43] == HRR_RANDOM:
            offer = tls_record(hello('ClientHello', OFFER, ext(51, vec(b''))))
            return list(TLS(wire, tls_session=TLS(offer, tls_session=tlsSession()).tls_session).msg)
        return list(TLS(wire).msg)

    def test_each_case_reads_as_the_mimic_does(self) -> None:
        from scapy.packet import Raw

        for (name, last), _, _, _, wire, _ in cases():
            with self.subTest(case=name, last=last):
                refused = outcome('scapy', name, last) in ('refuse', 'own')
                self.assertEqual([isinstance(message, Raw) for message in self.read(wire)], [refused])
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
