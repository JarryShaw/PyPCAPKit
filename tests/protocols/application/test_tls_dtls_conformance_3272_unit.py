# -*- coding: utf-8 -*-
"""TLS and DTLS format and value rules warn on a parse and are refused on a construction (#3272).

Each rule below is one an RFC sets and the decoder can read past, so, as #3234 rules, a
parse warns once per rule and reads on, a rebuild of the parse is byte-exact and warns
as it did, and a fresh construction raises:

* a record past ``2 ** 14 + 2048`` octets (RFC 5246, section 6.2.3), or past
  ``2 ** 14 + 256`` in a TLS 1.3 or DTLS 1.3 one (RFC 9846, section 5.2; RFC 9147,
  section 4), and a unified header's ciphertext under 16 octets (RFC 9147, section
  4.2.3);
* a ``handshake``, ``alert`` or ``change_cipher_spec`` record of no octets (RFC 5246,
  section 6.2.1), and a ``change_cipher_spec`` other than 1 (RFC 5246, section 7.1);
* a hello's ``legacy_session_id`` over 32 octets, an empty or odd ``cipher_suites``, empty
  ``legacy_compression_methods``, and a DTLS 1.3 ``ClientHello``'s extensions under 8
  octets (RFC 9846, section 4.2.2; RFC 9147, section 5.3);
* an extension's vector under its RFC's bound, two host names, padding other than zeros,
  a ``record_size_limit`` below 64, an odd ``supported_versions``, and an ECH config's
  ``cipher_suites`` of no whole number of 4-octet suites (RFC 9849, section 4).

A header sniffed for a record keeps refusing past ``2 ** 14 + 2048``. ``PCAPKIT_MIMIC``
follows each engine as the Mimic Mode table has it. Every case builds its octets in
memory and reads no capture.

"""
from __future__ import annotations

import contextlib
import importlib.util
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): pure-Python record and handshake checks, the same on every
#: interpreter.
__tier__ = 'LATEST'

#: The longest fragment a legacy record header may declare.
LIMIT = 2 ** 14 + 2048
#: The longest fragment of a TLS 1.3 record.
LIMIT13 = 2 ** 14 + 256


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def vec(data: bytes, width: int) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body, 2)


#: A ``supported_versions`` listing TLS 1.3 and 1.2, which makes a ``ClientHello`` TLS 1.3's.
TLS13 = ext(43, vec(b'\x03\x04\x03\x03', 1))
#: A ``supported_versions`` listing DTLS 1.3 alone.
DTLS13 = ext(43, vec(b'\xfe\xfc', 1))


def client_hello(*, session_id: bytes = b'', suites: bytes = b'\x13\x01', compression: bytes = b'\x00',
                 extensions: 'Optional[bytes]' = None, dtls: bool = False) -> bytes:
    """A ``ClientHello`` body, DTLS's with an empty cookie."""
    body = (b'\xfe\xfd' if dtls else b'\x03\x03') + bytes(32) + vec(session_id, 1)
    if dtls:
        body += vec(b'', 1)
    body += vec(suites, 2) + vec(compression, 1)
    return body if extensions is None else body + vec(extensions, 2)


def server_hello(*, session_id: bytes = b'', extensions: 'Optional[bytes]' = None) -> bytes:
    """A ``ServerHello`` body."""
    body = b'\x03\x03' + bytes(32) + vec(session_id, 1) + b'\x13\x01\x00'
    return body if extensions is None else body + vec(extensions, 2)


def tls(fragment: bytes, content_type: int = 23) -> bytes:
    """A TLS 1.2 record."""
    return bytes([content_type]) + b'\x03\x03' + vec(fragment, 2)


def dtls(fragment: bytes, content_type: int = 23) -> bytes:
    """A DTLS 1.2 record of epoch 0."""
    return bytes([content_type]) + b'\xfe\xfd' + bytes(2) + (1).to_bytes(6, 'big') + vec(fragment, 2)


def handshake(msg_type: int, body: bytes, *, dtls_: bool = False) -> bytes:
    """A handshake message, unfragmented, with DTLS's fragment header if ``dtls_``."""
    header = bytes([msg_type]) + len(body).to_bytes(3, 'big')
    if dtls_:
        header += bytes(5) + len(body).to_bytes(3, 'big')
    return header + body


def hello_record(body: bytes, *, msg_type: int = 1, dtls_: bool = False) -> bytes:
    """A ``handshake`` record carrying one hello."""
    message = handshake(msg_type, body, dtls_=dtls_)
    return dtls(message, 22) if dtls_ else tls(message, 22)


def padded(size: int, build: 'Any') -> bytes:
    """The record ``build`` makes of a ``padding`` extension, the fragment ``size`` octets long."""
    blank = build(0)
    return build(size - (len(blank) - (13 if blank[1] == 0xFE else 5)))


def unified(fragment: bytes) -> bytes:
    """A DTLS 1.3 unified-header record with an 8-bit sequence number and its length."""
    return b'\x25\x2a' + vec(fragment, 2)


#: Each record rule: name, octets, the class reading them, and the warning it raises.
RECORDS = (
    ('TLS record past 2 ** 14 + 2048', tls(bytes(LIMIT + 1)), 'TLS', 'record length 18433: exceeds 18432'),
    ('TLS 1.3 record past 2 ** 14 + 256',
     padded(LIMIT13 + 1, lambda size: hello_record(client_hello(extensions=TLS13 + ext(21, bytes(size))))),
     'TLS', r'^TLS 1\.3: invalid record length 16641: exceeds 16640'),
    ('DTLS 1.3 record past 2 ** 14 + 256',
     padded(LIMIT13 + 1, lambda size: hello_record(client_hello(extensions=DTLS13 + ext(23, b'') + ext(21, bytes(size)),
                                                                dtls=True), dtls_=True)),
     'DTLS', r'^DTLS 1\.3: invalid record length 16641: exceeds 16640'),
    ('empty handshake record', tls(b'', 22), 'TLS', 'invalid handshake record: empty'),
    ('empty alert record', tls(b'', 21), 'TLS', 'invalid alert record: empty'),
    ('empty change_cipher_spec record', tls(b'', 20), 'TLS', 'invalid change_cipher_spec record: empty'),
    ('empty DTLS handshake record', dtls(b'', 22), 'DTLS', 'invalid handshake record: empty'),
    ('empty DTLS alert record', dtls(b'', 21), 'DTLS', 'invalid alert record: empty'),
    ('empty DTLS change_cipher_spec record', dtls(b'', 20), 'DTLS', 'invalid change_cipher_spec record: empty'),
    ('change_cipher_spec of 2', tls(b'\x02', 20), 'TLS', 'invalid change_cipher_spec: 2, not 1'),
    ('DTLS change_cipher_spec of 0', dtls(b'\x00', 20), 'DTLS', 'invalid change_cipher_spec: 0, not 1'),
    ('unified header under 16 octets', unified(bytes(15)), 'DTLS', 'ciphertext of 15 octets: shorter than'),
)

#: Each hello rule: name, octets, the class reading them, and the warning it raises.
HELLOS = (
    ('ClientHello session ID of 33 octets', hello_record(client_hello(session_id=bytes(33))), 'TLS',
     'client_hello.session_id: longer than 32 octets'),
    ('ServerHello session ID of 33 octets', hello_record(server_hello(session_id=bytes(33)), msg_type=2), 'TLS',
     'server_hello.session_id: longer than 32 octets'),
    ('empty cipher_suites', hello_record(client_hello(suites=b'')), 'TLS', 'client_hello.cipher_suites: empty'),
    ('odd cipher_suites', hello_record(client_hello(suites=b'\x13\x01\x13')), 'TLS',
     'client_hello.cipher_suites: an odd number of octets'),
    ('empty compression methods', hello_record(client_hello(compression=b'')), 'TLS',
     'client_hello.compression_methods: empty'),
    ('DTLS 1.3 ClientHello extensions of 7 octets', hello_record(client_hello(extensions=DTLS13, dtls=True),
                                                                 dtls_=True), 'DTLS',
     'client_hello.extensions: shorter than 8 octets'),
)

#: A ``pre_shared_key`` identity and binder of the shortest lengths allowed.
IDENTITY, BINDER = vec(b'i', 2) + bytes(4), vec(bytes(32), 1)


def ech_config(key: bytes = b'k', suites: bytes = b'\x00\x01\x00\x01', name: bytes = b'n') -> bytes:
    """An ``ECHConfig`` of version 0xFE0D, its key, cipher suites and public name as given."""
    contents = b'\x01\x00\x20' + vec(key, 2) + vec(suites, 2) + b'\x00' + vec(name, 1) + vec(b'', 2)
    return b'\xfe\x0d' + vec(contents, 2)


#: Each extension rule: name, the extension, the message carrying it (1, 2 or 8), and the
#: warning it raises; ``None`` for a case breaking no rule.
EXTENSIONS = (
    ('server_name empty list', ext(0, vec(b'', 2)), 1, r'\[Extension 0\] invalid server_name_list: empty'),
    ('server_name empty HostName', ext(0, vec(b'\x00' + vec(b'', 2), 2)), 1, 'invalid HostName: empty'),
    ('server_name two host names', ext(0, vec(b'\x00' + vec(b'a', 2) + b'\x00' + vec(b'b', 2), 2)), 1,
     'invalid server_name_list: more than one host_name'),
    ('server_name one host name', ext(0, vec(b'\x00' + vec(b'a', 2), 2)), 1, None),
    ('status_request empty ResponderID', ext(5, b'\x01' + vec(vec(b'', 2), 2) + vec(b'', 2)), 1,
     'invalid ResponderID: empty'),
    ('status_request no ResponderID', ext(5, b'\x01' + vec(b'', 2) + vec(b'', 2)), 1, None),
    ('supported_groups empty', ext(10, vec(b'', 2)), 1, 'invalid named_group_list: empty'),
    ('ec_point_formats empty', ext(11, vec(b'', 1)), 1, 'invalid ec_point_format_list: empty'),
    ('signature_algorithms empty', ext(13, vec(b'', 2)), 1, 'invalid supported_signature_algorithms: empty'),
    ('ALPN empty ProtocolName', ext(16, vec(vec(b'', 1) + vec(b'h2', 1), 2)), 1, 'invalid ProtocolName: empty'),
    ('ALPN empty list', ext(16, vec(b'', 2)), 1, 'invalid protocol_name_list: shorter than 2 octets'),
    ('ALPN one name', ext(16, vec(vec(b'h', 1), 2)), 1, None),
    ('signed_certificate_timestamp empty list', ext(18, vec(b'', 2)), 2, 'invalid sct_list: empty'),
    ('signed_certificate_timestamp empty SCT', ext(18, vec(vec(b'', 2), 2)), 2, 'invalid SerializedSCT: empty'),
    ('padding not zeros', ext(21, b'\x00\x01'), 1, 'invalid padding: not all zeros'),
    ('padding of zeros', ext(21, bytes(3)), 1, None),
    ('compress_certificate empty', ext(27, vec(b'', 1)), 1, 'invalid algorithms: empty'),
    ('record_size_limit 63', ext(28, b'\x00\x3f'), 1, 'invalid record_size_limit: 63, below 64'),
    ('record_size_limit 64', ext(28, b'\x00\x40'), 1, None),
    ('pre_shared_key no identity', ext(41, vec(b'', 2) + vec(BINDER, 2)), 1,
     'invalid identities: shorter than 7 octets'),
    ('pre_shared_key empty identity', ext(41, vec(vec(b'', 2) + bytes(4) + IDENTITY, 2) + vec(BINDER * 2, 2)), 1,
     'invalid identity: empty'),
    ('pre_shared_key binder of 31 octets', ext(41, vec(IDENTITY * 2, 2) + vec(vec(bytes(31), 1) + BINDER, 2)), 1,
     'invalid PskBinderEntry: shorter than 32 octets'),
    ('pre_shared_key no binder', ext(41, vec(IDENTITY, 2) + vec(b'', 2)), 1,
     'invalid binders: shorter than 33 octets'),
    ('pre_shared_key shortest', ext(41, vec(IDENTITY, 2) + vec(BINDER, 2)), 1, None),
    ('supported_versions empty', ext(43, vec(b'', 1)), 1, r'\[Extension 43\] invalid versions: empty'),
    ('supported_versions odd', ext(43, vec(b'\x03\x04\x03', 1)), 1, 'invalid versions: an odd number of octets'),
    ('cookie empty', ext(44, vec(b'', 2)), 1, 'invalid cookie: empty'),
    ('psk_key_exchange_modes empty', ext(45, vec(b'', 1)), 1, 'invalid ke_modes: empty'),
    ('key_share empty key_exchange', ext(51, vec(b'\x00\x1d' + vec(b'', 2), 2)), 1,
     'invalid key_exchange: empty'),
    ('key_share empty ffdhe2048 key_exchange', ext(51, vec(b'\x01\x00' + vec(b'', 2), 2)), 1,
     'invalid key_exchange: empty'),
    ('key_share no share', ext(51, vec(b'', 2)), 1, None),
    ('ServerHello key_share empty key_exchange', ext(51, b'\x00\x1d' + vec(b'', 2)), 2,
     'invalid key_exchange: empty'),
    ('encrypted_client_hello empty payload', ext(0xFE0D, b'\x00\x00\x01\x00\x01\x05' + vec(b'', 2) + vec(b'', 2)),
     1, 'invalid payload: empty'),
    ('encrypted_client_hello empty ECHConfigList', ext(0xFE0D, vec(b'', 2)), 8, 'invalid ECHConfigList: empty'),
    ('encrypted_client_hello empty HpkePublicKey', ext(0xFE0D, vec(ech_config(key=b''), 2)), 8,
     'invalid HpkePublicKey: empty'),
    ('encrypted_client_hello no cipher suite', ext(0xFE0D, vec(ech_config(suites=b''), 2)), 8,
     'invalid cipher_suites: shorter than 4 octets'),
    ('encrypted_client_hello cipher_suites of 2 octets', ext(0xFE0D, vec(ech_config(suites=b'\x00\x01'), 2)), 8,
     'invalid cipher_suites: shorter than 4 octets'),
    ('encrypted_client_hello cipher_suites of 6 octets',
     ext(0xFE0D, vec(ech_config(suites=b'\x00\x01\x00\x01\x00\x01'), 2)), 8,
     'invalid cipher_suites: 6 octets, not a whole number of suites'),
    ('encrypted_client_hello empty public_name', ext(0xFE0D, vec(ech_config(name=b''), 2)), 8,
     'invalid public_name: empty'),
    ('encrypted_client_hello one config', ext(0xFE0D, vec(ech_config(), 2)), 8, None),
)


def extension_record(extension: bytes, msg_type: int) -> bytes:
    """A record carrying ``extension`` in a ``ClientHello``, a ``ServerHello`` or an ``EncryptedExtensions``."""
    if msg_type == 1:
        return hello_record(client_hello(extensions=extension))
    if msg_type == 2:
        return hello_record(server_hello(extensions=extension), msg_type=2)
    return hello_record(vec(extension, 2), msg_type=8)


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def klass(name: str) -> 'Any':
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS
        return {'TLS': TLS, 'DTLS': DTLS}[name]

    def warns_once(self, klass: 'Any', wire: bytes, pattern: str) -> 'Any':
        """Parse ``wire``, require exactly one warning matching ``pattern``, and a rebuild repeating it."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = klass(wire, len(wire))
            rebuilt = klass.from_data(parsed.info)
        messages = [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]
        self.assertEqual(len(messages), 2, messages)
        for message in messages:
            self.assertRegex(message, pattern)
        self.assertEqual(parsed.data, wire)
        self.assertEqual(rebuilt.data, wire)
        return parsed

    def silent(self, klass: 'Any', wire: bytes) -> 'Any':
        """Parse ``wire`` and rebuild it with no warning."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            parsed = klass(wire, len(wire))
            self.assertEqual(klass.from_data(parsed.info).data, wire)
        return parsed

    def refused(self, klass: 'Any', parsed: 'Any', pattern: str) -> None:
        """A construction from ``parsed``'s fields raises."""
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, pattern):
            klass.from_fields(**self.fields(parsed.info))

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        if 'sequence_long' in info:
            return {'ciphertext': True, 'epoch': info.epoch, 'sequence_number': info.sequence_number,
                    'sequence_long': info.sequence_long, 'length_present': info.length is not None,
                    'content': info.content}
        keywords = {'content_type': info.content_type, 'version': info.version, 'content': info.content}
        if 'epoch' in info:
            keywords.update(epoch=info.epoch, sequence_number=info.sequence_number)
        return keywords


class RecordTests(_Case):
    """A record breaking a rule is read on, rebuilt exactly and refused on a construction."""

    def test_each_rule(self) -> None:
        for (name, wire, klass, pattern) in RECORDS:
            with self.subTest(rule=name):
                parsed = self.warns_once(self.klass(klass), wire, pattern)
                self.refused(self.klass(klass), parsed, pattern)

    def test_the_bounds_and_empty_application_data(self) -> None:
        cases = (
            ('TLS record of 2 ** 14 + 2048', tls(bytes(LIMIT)), 'TLS'),
            ('TLS 1.3 record of 2 ** 14 + 256',
             padded(LIMIT13, lambda size: hello_record(client_hello(extensions=TLS13 + ext(21, bytes(size))))), 'TLS'),
            ('TLS 1.2 record of 2 ** 14 + 2048 holding a hello',
             padded(LIMIT, lambda size: hello_record(client_hello(extensions=ext(21, bytes(size))))), 'TLS'),
            ('empty application_data record', tls(b''), 'TLS'),
            ('change_cipher_spec of 1', tls(b'\x01', 20), 'TLS'),
            ('unified header of 16 octets', unified(bytes(16)), 'DTLS'),
        )
        for (name, wire, klass) in cases:
            with self.subTest(case=name):
                self.silent(self.klass(klass), wire)
        self.assertEqual((len(cases[1][1]) - 5, len(cases[2][1]) - 5), (LIMIT13, LIMIT))

    def test_a_construction_at_the_bound_builds(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        self.assertEqual(TLS.from_fields(data=bytes(LIMIT)).data, tls(bytes(LIMIT)))


class HelloTests(_Case):
    """A hello breaking a rule is read on, rebuilt exactly and refused on a construction."""

    def test_each_rule(self) -> None:
        for (name, wire, klass, pattern) in HELLOS:
            with self.subTest(rule=name):
                parsed = self.warns_once(self.klass(klass), wire, pattern)
                self.refused(self.klass(klass), parsed, pattern)

    def test_an_odd_cipher_suites_is_kept_as_its_octets(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        wire = hello_record(client_hello(suites=b'\x13\x01\x13', extensions=ext(0, vec(b'\x00' + vec(b'a', 2), 2))))
        with self.assertWarns(ProtocolWarning):
            hello = self.klass('TLS')(wire, len(wire)).info.content[0].body
        self.assertEqual(hello.cipher_suites, b'\x13\x01\x13')
        self.assertEqual(hello.compression_methods, (0,))
        self.assertEqual(hello.extensions[0].data.server_name_list[0].name, b'a')

    def test_the_bounds(self) -> None:
        cases = (
            ('session ID of 32 octets', hello_record(client_hello(session_id=bytes(32))), 'TLS'),
            ('TLS 1.2 ClientHello extensions of 4 octets', hello_record(client_hello(extensions=ext(23, b''))),
             'TLS'),
            ('TLS 1.3 ClientHello extensions of 7 octets',
             hello_record(client_hello(extensions=ext(43, vec(b'\x03\x04', 1)))), 'TLS'),
            ('DTLS 1.3 ClientHello extensions of 11 octets',
             hello_record(client_hello(extensions=DTLS13 + ext(23, b''), dtls=True), dtls_=True), 'DTLS'),
        )
        for (name, wire, klass) in cases:
            with self.subTest(case=name):
                self.silent(self.klass(klass), wire)

    def test_the_version_peek_reports_nothing(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        wire = hello_record(client_hello(session_id=bytes(33), extensions=TLS13))
        with self.assertWarnsRegex(ProtocolWarning, r'^TLS 1\.3: invalid client_hello\.session_id') as caught:
            parsed = self.klass('TLS')(wire, len(wire))
        self.assertEqual((parsed.alias, len(caught.warnings)), ('TLS 1.3', 1))


class ExtensionTests(_Case):
    """An extension breaking a rule is read on, rebuilt exactly and refused on a construction."""

    def test_each_rule(self) -> None:
        for (name, extension, msg_type, pattern) in EXTENSIONS:
            with self.subTest(rule=name):
                wire = extension_record(extension, msg_type)
                if pattern is None:
                    self.silent(self.klass('TLS'), wire)
                    continue
                parsed = self.warns_once(self.klass('TLS'), wire, pattern)
                self.refused(self.klass('TLS'), parsed, pattern)

    def test_an_odd_supported_versions_is_kept_as_its_octets(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        extension = ext(43, vec(b'\x03\x04\x03', 1))
        with self.assertWarns(ProtocolWarning):
            parsed = self.klass('TLS')(extension_record(extension, 1))
        self.assertEqual(parsed.info.content[0].body.extensions[0].data, extension[4:])
        self.assertEqual(parsed.alias, 'TLS 1.2')

    def test_a_construction_from_keywords_is_refused(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.protocols.application.ssl.data import ClientHello, Handshake
        from pcapkit.utilities.exceptions import ProtocolError

        for (code, kwargs, pattern) in ((ExtensionType.server_name, {'server_name_list': ()}, 'server_name_list'),
                                        (ExtensionType.record_size_limit, {'record_size_limit': 0}, 'below 64'),
                                        (ExtensionType.padding, {'padding': b'\x01'}, 'not all zeros')):
            hello = ClientHello(version=0x0303, random=bytes(32), session_id=b'', cookie=None, cipher_suites=(0x1301,),
                                compression_methods=(0,), extensions=((code, kwargs),))
            with self.subTest(extension=code), self.assertRaisesRegex(ProtocolError, pattern):
                self.klass('TLS').from_fields(content_type=22, content=(Handshake(msg_type=1, length=0, body=hello),))

    def test_a_certificate_status_without_a_response(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.utilities.warnings import ProtocolWarning

        # NOTE: no Certificate body decodes (#2437), so its extensions are read by hand.
        proto = self.silent(self.klass('TLS'), tls(b'\x01\x00', 21))
        for (response, pattern) in ((b'', 'invalid OCSPResponse: empty'), (b'\x30', None)):
            extension = ext(5, b'\x01' + len(response).to_bytes(3, 'big') + response)
            with self.subTest(response=response), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                read = proto._read_tls_extensions  # pylint: disable=protected-access
                data, = read(extension, msg_type=HandshakeType.certificate)
            self.assertEqual(data.data.response, response)
            messages = [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]
            self.assertEqual(len(messages), pattern is not None)
            if pattern is not None:
                self.assertRegex(messages[0], pattern)

    def test_a_registered_decoding_of_another_type_is_not_held_to_them(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.protocols.application.ssl.data import Padding
        from pcapkit.protocols.application.ssl.protocol import SSL
        from pcapkit.protocols.application.ssl.schema import UnknownExtension

        def parser(ext_type: object, schema: object, *, msg_type: object) -> object:  # pylint: disable=unused-argument
            return Padding(padding=b'\x01')

        def constructor(ext_type: object, data: 'Any' = None, *, msg_type: object,  # pylint: disable=unused-argument
                        **kwargs: object) -> object:
            return UnknownExtension(data=data.padding)

        shipped = dict(SSL.__extension__)
        try:
            SSL.__extension__[ExtensionType.heartbeat] = (parser, constructor)
            parsed = self.silent(self.klass('TLS'), extension_record(ext(15, b'\x01'), 1))
            self.assertEqual(parsed.info.content[0].body.extensions[0].data, Padding(padding=b'\x01'))
        finally:
            SSL.__extension__.clear()
            SSL.__extension__.update(shipped)


class SniffTests(_Case):
    """Octets sniffed for a record still open none past the bound, and say nothing."""

    def test_the_record_header(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, 'record_overflow'):
            self.klass('TLS').record_header(tls(bytes(LIMIT + 1)))

    def test_a_record_after_another(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        alert = tls(b'\x01\x00', 21)
        for (name, klass, wire) in (
                ('TLS', 'TLS', alert + tls(bytes(LIMIT + 1))),
                ('DTLS', 'DTLS', dtls(b'\x01\x00', 21) + dtls(bytes(LIMIT + 1))),
                ('unified header under 16 octets', 'DTLS', dtls(b'\x01\x00', 21) + unified(bytes(15))),
                ('unified header under 16 octets, no length', 'DTLS', dtls(b'\x01\x00', 21) + b'\x21\x2a' + bytes(15)),
        ):
            with self.subTest(record=name):
                parsed = self.silent(self.klass(klass), wire)
                self.assertIs(type(parsed.payload), Raw)
                self.assertIsNone(parsed.payload.info.error)

    def test_a_segment_on_the_tls_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.warnings import ProtocolWarning

        record = tls(bytes(LIMIT + 1))
        segment = (b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)) + record
        with self.assertWarnsRegex(ProtocolWarning, 'record_overflow'):
            parsed = TCP(segment, len(segment))
        self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2')


class MimicTests(_Case):
    """Each ``PCAPKIT_MIMIC`` value follows its engine, as the Mimic Mode table has it."""

    #: The rules ``dpkt`` and ``scapy`` refuse in a TLS record; Scapy imports an x25519 key, but
    #: no ffdhe2048 one.
    REFUSED = {'dpkt': {'odd cipher_suites'},
               'scapy': {'odd cipher_suites', 'supported_versions odd', 'key_share empty key_exchange',
                         'ServerHello key_share empty key_exchange'}}

    #: The rules Wireshark refuses: each empty record ends its octets, and ``dissect_ssl3_record``
    #: and ``dissect_dtls_record`` read the octet after its header (#3316).
    WIRESHARK_REFUSED = {'empty handshake record', 'empty alert record', 'empty change_cipher_spec record',
                         'empty DTLS handshake record', 'empty DTLS alert record',
                         'empty DTLS change_cipher_spec record'}
    #: The rules Wireshark reads on but flags, as tshark 4.6.10 reports each, so as unset (#3316):
    #: ``record_length_invalid``, and ``malformed_vector_length`` or ``malformed_trailing_data``.
    WIRESHARK_FLAGGED = {
        'TLS record past 2 ** 14 + 2048', 'empty cipher_suites', 'odd cipher_suites', 'empty compression methods',
        'server_name empty list', 'server_name empty HostName', 'supported_groups empty',
        'signature_algorithms empty', 'ALPN empty ProtocolName', 'ALPN empty list',
        'signed_certificate_timestamp empty list', 'signed_certificate_timestamp empty SCT',
        'compress_certificate empty', 'pre_shared_key no identity', 'pre_shared_key empty identity',
        'pre_shared_key binder of 31 octets', 'pre_shared_key no binder', 'supported_versions empty',
        'supported_versions odd', 'cookie empty', 'psk_key_exchange_modes empty', 'key_share empty key_exchange',
        'key_share empty ffdhe2048 key_exchange', 'ServerHello key_share empty key_exchange',
        'encrypted_client_hello empty ECHConfigList', 'encrypted_client_hello no cipher suite',
        'encrypted_client_hello cipher_suites of 2 octets', 'encrypted_client_hello cipher_suites of 6 octets',
    }

    def cases(self) -> 'Iterator[tuple[str, Any, bytes]]':
        for (name, wire, klass, _) in RECORDS + HELLOS:
            yield name, self.klass(klass), wire
        for (name, extension, msg_type, pattern) in EXTENSIONS:
            if pattern is not None:
                yield name, self.klass('TLS'), extension_record(extension, msg_type)

    def test_the_wireshark_sets_name_real_cases(self) -> None:
        names = {name for (name, _, _) in self.cases()}
        self.assertLessEqual(self.WIRESHARK_REFUSED | self.WIRESHARK_FLAGGED, names)

    def test_wireshark_reads_each_as_it_does(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        patterns = {name: pattern for (name, _, _, pattern) in RECORDS + HELLOS + EXTENSIONS}
        with mimic('wireshark'):
            for (name, klass, wire) in self.cases():
                with self.subTest(rule=name):
                    if name in self.WIRESHARK_REFUSED:
                        with self.assertRaisesRegex(ProtocolError, patterns[name]):
                            klass(wire, len(wire))
                    elif name in self.WIRESHARK_FLAGGED:
                        parsed = self.warns_once(klass, wire, patterns[name])
                        self.refused(klass, parsed, patterns[name])
                    else:
                        parsed = self.silent(klass, wire)
                        self.assertEqual(klass.from_fields(**self.fields(parsed.info)).data, wire)

    def test_dpkt_and_scapy_read_a_tls_record_as_they_do(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ('dpkt', 'scapy'):
            with mimic(value):
                for (name, klass, wire) in self.cases():
                    if klass.__name__ == 'DTLS':
                        continue
                    with self.subTest(mimic=value, rule=name):
                        if name in self.REFUSED[value]:
                            with self.assertRaises(ProtocolError):
                                klass(wire, len(wire))
                        else:
                            parsed = self.silent(klass, wire)
                            self.assertEqual(klass.from_fields(**self.fields(parsed.info)).data, wire)

    @unittest.skipUnless(importlib.util.find_spec('scapy'), 'Scapy is not installed')
    def test_the_curves_scapy_imports(self) -> None:
        from scapy.layers.tls.crypto.groups import _tls_named_curves

        from pcapkit.protocols.application.ssl.const import _SCAPY_CURVES

        self.assertEqual(_SCAPY_CURVES, frozenset(_tls_named_curves))

    def test_dpkt_and_scapy_leave_a_dtls_record_to_its_rfcs(self) -> None:
        dtls_cases = [(name, wire, pattern) for (name, wire, klass, pattern) in RECORDS + HELLOS if klass == 'DTLS']
        self.assertTrue(dtls_cases)
        for value in ('dpkt', 'scapy'):
            with mimic(value):
                for (name, wire, pattern) in dtls_cases:
                    with self.subTest(mimic=value, rule=name):
                        parsed = self.warns_once(self.klass('DTLS'), wire, pattern)
                        self.refused(self.klass('DTLS'), parsed, pattern)


if __name__ == '__main__':
    unittest.main()
