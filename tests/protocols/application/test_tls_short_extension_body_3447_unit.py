# -*- coding: utf-8 -*-
"""A TLS extension body too short for its first field warns on a parse and is refused on a
construction, unset and under ``wireshark``, and is refused under ``scapy``.

GitHub issue #3447. No structure opening with a two-octet length or field reads from a body of
under two octets: ``ServerNameList`` (RFC 6066 section 3), ``NamedGroupList`` (RFC 9846 section
4.3.7), ``SignatureSchemeList`` (RFC 9846 section 4.3.3), ``ProtocolNameList`` (RFC 7301 section
3.1), ``SignedCertificateTimestampList`` (RFC 6962 section 3.3), ``RecordSizeLimit`` (RFC 8449
section 4), ``OfferedPsks`` and a ``ServerHello``'s ``selected_identity`` (RFC 9846 section
4.3.11), a ``ServerHello``'s or ``HelloRetryRequest``'s ``selected_version`` (RFC 9846 section
4.3.1), ``Cookie`` (RFC 9846 section 4.3.2), a ``key_share`` (RFC 9846 section 4.3.8) and
``ECHEncryptedExtensions`` (RFC 9849 section 5). Nor does an odd number of octets hold a list of
two-octet groups or signature schemes. Each is kept as its octets.

Unset, each warns on a parse, rebuilds byte-exactly, and is refused on a construction. ``dpkt``
reads and builds each silently, as ``parse_extensions`` keeps every body raw. Wireshark 5.0.0's
``epan/dissectors/packet-tls-utils.c``, confirmed with tshark 5.0.0:

* ``ssl_add_vector`` flags a vector's length cut by the body, "No more room for vector of length
  2", and ``ssl_end_vector`` an odd list's last octet, so ``wireshark`` is as unset (#3316), but
  for an empty ``server_name`` or ``key_share``, which ``ssl_dissect_hnd_hello_ext_server_name``
  and ``ssl_dissect_hnd_hello_ext_key_share`` return on;
* ``proto_tree_add_item`` reads a two-octet field past the body into the next extension, flagged
  as "Dissector processed too much data", and past a ``ClientHello`` or DTLS message, which it
  bounds, where the extension ends its list, which throws: ``Malformed Packet``. So such a body is
  refused there alone (#3296). A TLS ``ServerHello``, ``HelloRetryRequest`` or
  ``EncryptedExtensions`` is read in its whole segment, which pcapkit does not follow.

Scapy 2.8.0's ``Field.getfield`` (``scapy/fields.py``) reads such a length, field or list item past
a body of one octet or an odd list, so ``_TLSMsgListField.m2i`` (``scapy/layers/tls/record.py``)
keeps the hello and the messages after it in its record as one ``Raw``; ``scapy`` refuses each. It
reads an empty one silently, as the class's ``MayEnd`` length ends the reading, and keeps
``signed_certificate_timestamp`` and ``encrypted_client_hello`` as ``TLS_Ext_Unknown``.
``server_name``, ``pre_shared_key`` and ``key_share`` under ``scapy`` are #3408's, #3425's and
#3442's. A type TLS 1.3 does not list in its message, as a ``ServerHello``'s
``application_layer_protocol_negotiation``, reports that too unset (#3528). A DTLS record under
``dpkt`` or ``scapy`` reads as unset, as neither dissects DTLS. Where Scapy is installed, it reads
each case as the mimic does, on the release CI pins alone (#3404). Every octet string is built here.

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


#: Each body under test: the message, the type, the field its structure opens with, and whether
#: that is a vector's length rather than a field.
BODIES = (
    ('ClientHello', 0, 'server_name_list', True),
    ('ClientHello', 10, 'named_group_list', True),
    ('ClientHello', 13, 'supported_signature_algorithms', True),
    ('ClientHello', 16, 'protocol_name_list', True),
    ('ClientHello', 28, 'record_size_limit', False),
    ('ClientHello', 41, 'identities', True),
    ('ClientHello', 44, 'cookie', True),
    ('ClientHello', 51, 'client_shares', True),
    ('ServerHello', 16, 'protocol_name_list', True),
    ('ServerHello', 18, 'sct_list', True),
    ('ServerHello', 28, 'record_size_limit', False),
    ('ServerHello', 41, 'selected_identity', False),
    ('ServerHello', 43, 'selected_version', False),
    ('ServerHello', 51, 'server_share', False),
    ('HelloRetryRequest', 43, 'selected_version', False),
    ('HelloRetryRequest', 44, 'cookie', True),
    ('HelloRetryRequest', 51, 'selected_group', False),
    ('EncryptedExtensions', 10, 'named_group_list', True),
    ('EncryptedExtensions', 16, 'protocol_name_list', True),
    ('EncryptedExtensions', 28, 'record_size_limit', False),
    ('EncryptedExtensions', 65037, 'retry_configs', True),
)

#: The types Wireshark's dissector reads an empty body of silently.
WIRESHARK_EMPTY = (0, 51)
#: The types ``scapy`` reads as #3408, #3425 and #3442 have it, and those Scapy keeps as
#: ``TLS_Ext_Unknown``.
SCAPY_OWN, SCAPY_UNKNOWN = (0, 41, 51), (18, 65037)


def outcome(value: 'Optional[str]', code: int, body: bytes, vector: bool, last: bool, *,
            dtls: bool = False) -> 'Optional[str]':
    """What ``value`` does with ``body``: ``'warn'``, ``'refuse'``, or :data:`None` where it reads
    it silently."""
    if value in ('dpkt', 'scapy') and dtls:
        value = None
    if value is None:
        return 'warn'
    if value == 'wireshark':
        if not body and code in WIRESHARK_EMPTY:
            return None
        return 'refuse' if last and not vector else 'warn'
    if value == 'scapy':
        return 'refuse' if body and code not in SCAPY_UNKNOWN else None
    return None


def cases(*, scapy: bool = False) -> 'Iterator[tuple[tuple[str, int, str, bool], int, bytes, bool, bytes, str]]':
    """Each case: its name, the type, the body, whether it ends its list, its record, and the
    pattern of its report. With ``scapy``, those #3408, #3425 and #3442 have are left out."""
    for message, code, field, vector in BODIES:
        if scapy and code in SCAPY_OWN:
            continue
        report = f'invalid {field}: length cut' if vector else f'invalid {field}: shorter than 2 octets'
        for body in (b'', b'\x00', b'\xff'):
            for last in (True, False):
                wire = tls_record(carrying(message, ext(code, body), last=last))
                yield ((message, code, body.hex(), last), code, body, last, wire,
                       rf'\[Extension {code}\] {re.escape(report)}$')


#: An odd list of each type, by case: the message, the type, the list, and the vector named.
ODD = {
    'ClientHello, supported_groups': ('ClientHello', 10, vec(b'\x00\x1d\x00'), 'named_group_list'),
    'ClientHello, signature_algorithms': ('ClientHello', 13, vec(b'\x04\x03\x08'), 'supported_signature_algorithms'),
    'ClientHello, supported_versions': ('ClientHello', 43, vec(b'\x03\x04\x03', 1), 'versions'),
    'EncryptedExtensions, 1-octet supported_groups': ('EncryptedExtensions', 10, vec(b'\x00'), 'named_group_list'),
}

#: Structures an engine reads where the RFC defines none, by case: the message, the type, and
#: the vector named. Unset keeps each body as its octets, reporting its placement alone.
ENGINE_ONLY = {
    'ServerHello, supported_groups': ('ServerHello', 10, 'named_group_list'),
    'HelloRetryRequest, signature_algorithms': ('HelloRetryRequest', 13, 'supported_signature_algorithms'),
    'ServerHello, cookie': ('ServerHello', 44, 'cookie'),
}

#: The ``(message, type)`` pairs the ``TLS 1.3`` column of the IANA ExtensionType registry does not
#: list (RFC 9846 section 4.3), in a ``ServerHello`` its companion makes a TLS 1.3 one, which #3528
#: reports unset: Wireshark's ``case`` reads each structure, and ``dpkt`` and Scapy read each on.
UNLISTED = {('ServerHello', 10), ('ServerHello', 16), ('ServerHello', 18), ('ServerHello', 28),
            ('ServerHello', 44), ('HelloRetryRequest', 13)}
#: Each message's name, as the #3528 report has it.
NAMES = {'ServerHello': 'server_hello', 'HelloRetryRequest': 'hello_retry_request'}


def placement(value: 'Optional[str]', message: str, code: int) -> 'Optional[str]':
    """The pattern of the #3528 report of type ``code`` in a TLS ``message`` where ``value``
    reports it, else :data:`None`."""
    if value is not None or (message, code) not in UNLISTED:
        return None
    return rf'\[Extension {code}\] invalid placement: not specified for {NAMES[message]} in TLS 1\.3$'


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

        for case, code, body, last, wire, pattern in cases():
            vector = next(item[3] for item in BODIES if item[:2] == case[:2])
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                if value == 'scapy' and code in SCAPY_OWN:
                    continue
                act = outcome(value, code, body, vector, last)
                with self.subTest(case=case, mimic=value, act=act), mimic(value):
                    self.check(TLS, wire, code, body, pattern, act, placement(value, case[0], code))

    def test_a_refused_record_after_a_tcp_header_reads_as_raw_from_it_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for case, code, body, last, wire, pattern in cases():
            vector = next(item[3] for item in BODIES if item[:2] == case[:2])
            for value in ('wireshark', 'scapy'):
                if outcome(value, code, body, vector, last) != 'refuse' or (value == 'scapy' and code in SCAPY_OWN):
                    continue
                segment = TCP_HEADER + LATER + wire + LATER
                with self.subTest(case=case, mimic=value), mimic(value), reported() as messages:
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
        from pcapkit.protocols.application.ssl.data import (ClientHello, Extension, Handshake,
                                                            ServerHello)
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        builds = {
            'ClientHello, 1-octet supported_groups': (10, b'\x00', 1, bytes(range(32)),
                                                      'invalid named_group_list: length cut'),
            'ClientHello, empty record_size_limit': (28, b'', 1, bytes(range(32)),
                                                     'invalid record_size_limit: shorter than 2 octets'),
            'ServerHello, 1-octet supported_versions': (43, b'\x03', 2, bytes(range(32, 64)),
                                                        'invalid selected_version: shorter than 2 octets'),
            'HelloRetryRequest, empty cookie': (44, b'', 2, HRR_RANDOM, 'invalid cookie: length cut'),
        }
        for name, (code, body, msg_type, random, report) in builds.items():
            for typed in (False, True):
                ext_type = ExtensionType(code) if typed else code
                hs_type = HandshakeType(msg_type) if typed else msg_type
                extension = Extension(type=ext_type, data=body)
                if msg_type == 1:
                    made = ClientHello(version=0x0303, random=random, session_id=b'', cookie=None,
                                       cipher_suites=(0x1301,), compression_methods=(0,),
                                       extensions=(extension,))  # type: Any
                else:
                    made = ServerHello(version=0x0303, random=random, session_id=b'', cipher_suite=0x1301,
                                       compression_method=0, extensions=(extension,))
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

    def test_an_odd_list(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        acts = {None: 'warn', 'wireshark': 'warn', 'dpkt': None, 'scapy': 'refuse'}
        for name, (message, code, body, vector) in ODD.items():
            pattern = rf'\[Extension {code}\] invalid {vector}: an odd number of octets$'
            for last in (True, False):
                wire = tls_record(carrying(message, ext(code, body), last=last))
                for value, act in acts.items():
                    with self.subTest(case=name, last=last, mimic=value), mimic(value):
                        self.check(TLS, wire, code, body, pattern, act)

    def test_a_structure_only_an_engine_reads(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for name, (message, code, vector) in ENGINE_ONLY.items():
            pattern = rf'\[Extension {code}\] invalid {vector}: length cut$'
            for body in (b'', b'\x00'):
                wire = tls_record(carrying(message, ext(code, body), last=True))
                acts = {None: None, 'wireshark': 'warn', 'dpkt': None, 'scapy': 'refuse' if body else None}
                for value, act in acts.items():
                    with self.subTest(case=name, body=body.hex(), mimic=value), mimic(value):
                        self.check(TLS, wire, code, body, pattern, act, placement(value, message, code))

    def test_a_whole_field_is_the_control(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        controls = (('ClientHello', ext(28, b'\x40\x00')), ('ServerHello', ext(41, b'\x00\x00')),
                    ('HelloRetryRequest', ext(51, b'\x00\x1d')), ('ClientHello', ext(10, vec(b'\x00\x1d'))),
                    ('EncryptedExtensions', ext(10, vec(b'\x00\x1d'))), ('ClientHello', ext(13, vec(b'\x04\x03'))))
        for message, extension in controls:
            wire = tls_record(carrying(message, extension, last=True))
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(message=message, code=extension[:2].hex(), mimic=value), mimic(value), \
                        reported() as messages:
                    parsed = TLS(wire, len(wire))
                    self.assertNotIsInstance(self.data(parsed.info, int.from_bytes(extension[:2], 'big')), bytes)
                    self.assertEqual(TLS.from_data(parsed.info).data, wire)
                    self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                self.assertEqual(messages, [])


class LeadingFieldTests(unittest.TestCase):
    """The field each structure opens with, by which a body is too short for it."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_structure(self) -> None:
        """A leading field of any width counts, a fixed-length opaque among them (#3518); one opening
        with none, as with an opaque of no fixed length or a switch, is out of the rule's reach."""
        from pcapkit.protocols.application.ssl import protocol, schema

        expected = {
            schema.NamedGroupList: ('length', 2, 'named_group_list'),
            schema.OfferedPsks: ('identities_length', 2, 'identities'),
            schema.RecordSizeLimit: ('record_size_limit', 2, None),
            schema.KeyShareServerHello: ('server_share', 2, None),
            schema.SupportedVersionsClientHello: ('length', 1, 'versions'),
            schema.EarlyDataNewSessionTicket: ('max_early_data_size', 4, None),
            schema.ECHHelloRetryRequest: ('confirmation', 8, None),
            schema.Padding: None,
            schema.ECHExtension: None,
            schema.Empty: None,
        }
        for layout, lead in expected.items():
            with self.subTest(layout=layout.__name__):
                self.assertEqual(protocol._leading_field(layout), lead)  # pylint: disable=protected-access


class DtlsTests(_Case):
    """A DTLS record reads as unset under ``dpkt`` and ``scapy``, and as ``wireshark`` has it there."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for case, code, body, last, wire, pattern in cases():
            if case[0] not in ('ClientHello', 'ServerHello'):
                continue
            vector = next(item[3] for item in BODIES if item[:2] == case[:2])
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                act = outcome(value, code, body, vector, last, dtls=True)
                with self.subTest(case=case, mimic=value, act=act), mimic(value):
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

        for case, code, body, last, wire, _ in cases(scapy=True):
            vector = next(item[3] for item in BODIES if item[:2] == case[:2])
            with self.subTest(case=case):
                messages = self.read(wire)
                refused = outcome('scapy', code, body, vector, last) == 'refuse'
                self.assertEqual([isinstance(message, Raw) for message in messages], [refused])
        for name, (message, code, body, _) in ODD.items():
            for last in (True, False):
                with self.subTest(case=name, last=last):
                    self.assertEqual([type(item) for item in self.read(tls_record(
                        carrying(message, ext(code, body), last=last)))], [Raw])
        for name, (message, code, _) in ENGINE_ONLY.items():
            for body in (b'', b'\x00'):
                with self.subTest(case=name, body=body.hex()):
                    read = self.read(tls_record(carrying(message, ext(code, body), last=True)))
                    self.assertEqual([isinstance(item, Raw) for item in read], [bool(body)])
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
