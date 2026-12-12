# -*- coding: utf-8 -*-
"""The handshake messages after the hellos decode by ``SSL.__handshake__``, and heartbeat and
ACK records by their RFCs (#2969).

A body is read under its record's version, or the one a ``ServerHello`` before it in the record
selects (RFC 9846, section 4.3.1), a DTLS version as the TLS version it is defined from. RFC 5246,
section 7.4, and RFC 9846, section 4, give the structures, RFC 6347, section 4.2.1, the DTLS
``HelloVerifyRequest``, RFC 9147, sections 5.2 and 9, DTLS 1.3's messages and section 7 its
``ACK``, which RFC 8870, section 5.2.2, sends under each DTLS version, and RFC 6520, section 4,
the ``HeartbeatMessage``. RFC 9261, section 4, gives the ``ClientCertificateRequest``, RFC 6066,
sections 5 and 8, the ``CertificateURL`` and ``CertificateStatus``, RFC 4680, section 2, the
``SupplementalData``, RFC 8879, section 4, the ``CompressedCertificate``, and RFC 8870, section
5.2.2, the ``EKTKey``. A type a version defines no structure for stays its octets, and so does a
type only TLS 1.3 defines after a ``ServerHello`` selecting an earlier version, and a body other
than a hello's or an ``EncryptedExtensions``' that its structure does not read, silently.

The engine cases follow ``epan/dissectors/packet-tls-utils.c``, ``packet-tls.c`` and
``packet-dtls.c`` of Wireshark, Scapy 2.8.0's ``scapy/layers/tls`` and dpkt 1.9.8's
``dpkt/ssl.py``: a value Wireshark flags through ``ssl_add_vector`` is as unset where its RFC
refuses it (#3316) and warns and is built where its RFC allows it (#3359); Scapy keeps a
``KeyUpdate``, an ``EndOfEarlyData`` and a heartbeat record as ``Raw`` outside a TLS 1.3 session;
Wireshark has no ``case`` for ``RequestConnectionId``, ``NewConnectionId``, ``EKTKey`` or
``ClientCertificateRequest``, nor Scapy for the last; both read an SSL 3.0 ``CertificateVerify``'s
signature with a length. Neither dpkt nor Scapy dissects DTLS. Every case builds its octets in memory.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.protocols.application._tls import HRR_RANDOM, ext, handshake, vec

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): pure-Python record checks under a process variable.
__tier__ = 'LATEST'

#: Content types (RFC 5246 section 6.2.1, RFC 6520 section 3, RFC 9147 section 7).
HANDSHAKE, HEARTBEAT, ACK = 22, 24, 26
#: Legacy versions of SSL 3.0 and TLS 1.0 to 1.2, and of DTLS 1.0 and 1.2.
SSL30, TLS10, TLS11, TLS12 = 0x0300, 0x0301, 0x0302, 0x0303
DTLS10, DTLS12 = 0xFEFF, 0xFEFD
#: The ``supported_versions`` values of TLS 1.3 and DTLS 1.3.
TLS13, DTLS13 = 0x0304, 0xFEFC
#: Handshake message codes (RFC 9846 section 4, RFC 6347 section 4.2.1, RFC 9147 section 9).
HR, HVR, NST, EOED, EE, RCID, NCID, CERT, CR, SHD, CV, FIN, KU = 0, 3, 4, 5, 8, 9, 10, 11, 13, 14, 15, 20, 24
#: Handshake message codes of RFC 9261 section 4, RFC 6066 sections 5 and 8, RFC 4680 section 2, RFC 8879
#: section 4 and RFC 8870 section 5.2.2.
CCR, CURL, CSTAT, SUPP, CCERT, EKT = 17, 21, 22, 23, 25, 26
#: A ``signature_algorithms`` extension listing ``ecdsa_secp256r1_sha256``.
SIG_ALGS = ext(13, vec(b'\x04\x03'))
#: A ``CompressedCertificate`` of ``zlib`` and an ``EKTKey`` body.
CCERT_BODY = b'\x00\x01' + (100).to_bytes(3, 'big') + vec(b'zz', 3)
EKT_BODY = vec(b'k' * 16) + vec(b's' * 14) + b'\x00\x07' + b'\x00\x01\x00'
#: A DER certificate's octets, which a ``Certificate`` keeps as they are.
DER = b'\x30\x03\x02\x01\x01'
#: The engines a value is checked under, :data:`None` being unset.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


def tls_record(fragment: bytes, version: int = TLS12, content_type: int = HANDSHAKE) -> bytes:
    """A TLS record of ``content_type`` carrying ``fragment``."""
    return bytes([content_type]) + version.to_bytes(2, 'big') + vec(fragment)


def dtls_record(fragment: bytes, version: int = DTLS12, content_type: int = HANDSHAKE, epoch: int = 0) -> bytes:
    """A DTLS record of ``content_type`` and ``epoch`` carrying ``fragment``."""
    return bytes([content_type]) + version.to_bytes(2, 'big') + epoch.to_bytes(2, 'big') + bytes(6) + vec(fragment)


def dtls_message(msg_type: int, body: bytes, seq: int = 0) -> bytes:
    """An unfragmented DTLS handshake message of ``msg_type`` carrying ``body``."""
    length = len(body).to_bytes(3, 'big')
    return bytes([msg_type]) + length + seq.to_bytes(2, 'big') + bytes(3) + length + body


def server_hello(selected: 'Optional[int]', *, legacy: int = TLS12, random: bytes = b'\x11' * 32) -> bytes:
    """A ``ServerHello`` body of ``legacy`` version, whose ``supported_versions`` selects ``selected``."""
    extensions = b'' if selected is None else ext(43, selected.to_bytes(2, 'big'))
    return legacy.to_bytes(2, 'big') + random + vec(b'', 1) + b'\x13\x01\x00' + vec(extensions)


def record(dtls: bool, version: 'Optional[int]', msg_type: int, body: bytes, *, selected: 'Optional[int]' = None,
           legacy: 'Optional[int]' = None) -> bytes:
    """A record of one message, after a ``ServerHello`` selecting ``selected`` or of ``legacy`` where given."""
    make = dtls_message if dtls else handshake
    prefix = b''
    if selected is not None or legacy is not None:
        default = DTLS12 if dtls else TLS12
        prefix = make(2, server_hello(selected, legacy=legacy or default))
    fragment = prefix + make(msg_type, body)
    if dtls:
        return dtls_record(fragment, version or DTLS12)
    return tls_record(fragment, version or TLS12)


def url_and_hash(url: bytes, padding: int = 1) -> bytes:
    """A ``URLAndHash`` of ``url`` and ``padding``, its hash zero octets."""
    return vec(url) + bytes([padding]) + bytes(20)


def heartbeat(payload: bytes, padding: int, kind: int = 1) -> bytes:
    """A ``HeartbeatMessage`` of ``kind`` carrying ``payload`` and ``padding`` zero octets."""
    return bytes([kind]) + vec(payload) + bytes(padding)


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


class _Case(unittest.TestCase):
    """Shared checks."""

    @staticmethod
    def protocol(dtls: bool) -> 'Any':
        """:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` or :class:`~pcapkit.protocols.application.tls.protocol.TLS`."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS

        return DTLS if dtls else TLS

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        return {key: info[key] for key in keys if key in info}

    @staticmethod
    def last(info: 'Any') -> 'Any':
        """The content of a record parsed as ``info``: its last handshake message's body, or itself."""
        content = info.content
        return content[-1].body if isinstance(content, tuple) else content

    def round_trip(self, dtls: bool, wire: bytes) -> 'Any':
        """Parse ``wire`` silently, rebuild and construct it exactly and silently, and return its content."""
        with reported() as messages:
            parsed = self.protocol(dtls)(wire, len(wire))
            self.assertEqual(parsed.data, wire)
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
            self.assertEqual(self.protocol(dtls).from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages, [])
        return self.last(parsed.info)

    def behaves(self, dtls: bool, wire: bytes, pattern: str, behaviour: str) -> 'Any':
        """Check ``wire`` under the current engine: ``'refuse'`` warns on a parse and a rebuild and is
        refused on a construction, ``'warn'`` warns on each and is built, ``'silent'`` and ``'raw'``
        report nothing, the last keeping the content its octets. Return the content."""
        from pcapkit.utilities.exceptions import ProtocolError

        if behaviour in ('silent', 'raw'):
            content = self.round_trip(dtls, wire)
            self.assertEqual(isinstance(content, bytes), behaviour == 'raw', content)
            return content
        with reported() as messages:
            parsed = self.protocol(dtls)(wire, len(wire))
        self.assertEqual(parsed.data, wire)
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        with reported() as again:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
        self.assertEqual(again, messages)
        if behaviour == 'refuse':
            with self.assertRaisesRegex(ProtocolError, pattern):
                self.protocol(dtls).from_fields(**self.fields(parsed.info))
        else:
            with reported() as built:
                self.assertEqual(self.protocol(dtls).from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(len(built), 1, built)
            self.assertRegex(built[0], pattern)
        return self.last(parsed.info)


class BodyTests(_Case):
    """Each message decodes as its RFC defines it for the version it is read under."""

    def test_each_body_reads_under_its_version(self) -> None:
        nst13 = (3600).to_bytes(4, 'big') + (5).to_bytes(4, 'big') + vec(b'n', 1) + vec(b'tk') \
            + vec(ext(42, (1024).to_bytes(4, 'big')))
        cert13 = vec(b'', 1) + vec(vec(DER, 3) + vec(b''), 3)
        cr12 = vec(b'\x01\x40', 1) + vec(b'\x04\x03') + vec(vec(b'\x30\x00'))
        cases = [
            # (label, dtls, record version, selected, body's msg_type, body, model, fields)
            ('hello_request', False, TLS12, None, HR, b'', 'HelloRequest', {}),
            ('hello_request 1.3', False, TLS12, TLS13, HR, b'', None, {}),
            ('new_session_ticket', False, TLS12, None, NST, (7).to_bytes(4, 'big') + vec(b'tt'), 'NewSessionTicket',
             {'ticket_lifetime_hint': 7, 'ticket': b'tt'}),
            ('new_session_ticket 1.3', False, TLS12, TLS13, NST, nst13, 'NewSessionTicket13',
             {'ticket_lifetime': 3600, 'ticket_age_add': 5, 'ticket_nonce': b'n', 'ticket': b'tk'}),
            ('end_of_early_data', False, TLS12, None, EOED, b'', 'EndOfEarlyData', {}),
            ('end_of_early_data 1.1', False, TLS11, None, EOED, b'', None, {}),
            ('end_of_early_data dtls', True, DTLS12, None, EOED, b'', None, {}),
            ('certificate', False, TLS12, None, CERT, vec(vec(DER, 3), 3), 'Certificate',
             {'certificate_list': (DER,)}),
            ('certificate 1.3', False, TLS12, TLS13, CERT, cert13, 'Certificate13',
             {'certificate_request_context': b''}),
            ('certificate dtls', True, DTLS12, None, CERT, vec(vec(DER, 3), 3), 'Certificate',
             {'certificate_list': (DER,)}),
            ('certificate_request', False, TLS12, None, CR, cr12, 'CertificateRequest',
             {'certificate_types': (1, 64), 'supported_signature_algorithms': (0x0403,),
              'certificate_authorities': (b'\x30\x00',)}),
            ('certificate_request 1.1', False, TLS11, None, CR, vec(b'\x01', 1) + vec(vec(b'\x30\x00')),
             'CertificateRequest', {'certificate_types': (1,), 'supported_signature_algorithms': None}),
            ('certificate_request 1.3', False, TLS12, TLS13, CR, vec(b'', 1) + vec(ext(13, vec(b'\x04\x03'))),
             'CertificateRequest13', {'certificate_request_context': b''}),
            ('server_hello_done', False, TLS12, None, SHD, b'', 'ServerHelloDone', {}),
            ('server_hello_done 1.3', False, TLS12, TLS13, SHD, b'', None, {}),
            ('certificate_verify', False, TLS12, None, CV, b'\x04\x03' + vec(b'sig'), 'CertificateVerify',
             {'algorithm': 0x0403, 'signature': b'sig'}),
            ('certificate_verify 1.1', False, TLS11, None, CV, vec(b'sig'), 'CertificateVerify',
             {'algorithm': None, 'signature': b'sig'}),
            ('finished', False, TLS12, None, FIN, bytes(12), 'Finished', {'verify_data': bytes(12)}),
            ('key_update', False, TLS12, None, KU, b'\x01', 'KeyUpdate', {'request_update': 1}),
            ('key_update 1.1', False, TLS11, None, KU, b'\x01', None, {}),
            ('key_update dtls', True, DTLS12, None, KU, b'\x00', 'KeyUpdate', {'request_update': 0}),
            ('hello_verify_request tls', False, TLS12, None, HVR, b'\xfe\xff' + vec(b'c' * 20, 1), None, {}),
            ('hello_verify_request', True, DTLS10, None, HVR, b'\xfe\xff' + vec(b'c' * 20, 1), 'HelloVerifyRequest',
             {'server_version': DTLS10, 'cookie': b'c' * 20}),
            ('hello_verify_request 1.3', True, DTLS12, DTLS13, HVR, b'\xfe\xff' + vec(b'', 1), None, {}),
            ('request_connection_id', True, DTLS12, None, RCID, b'\x03', 'RequestConnectionId', {'num_cids': 3}),
            ('request_connection_id 1.0', True, DTLS10, None, RCID, b'\x03', None, {}),
            ('request_connection_id tls', False, TLS12, None, RCID, b'\x03', None, {}),
            ('new_connection_id', True, DTLS12, None, NCID, vec(vec(b'ab', 1) + vec(b'', 1)) + b'\x01',
             'NewConnectionId', {'cids': (b'ab', b''), 'usage': 1}),
        ]
        for label, dtls, version, selected, msg_type, body, model, values in cases:
            with self.subTest(label):
                content = self.round_trip(dtls, record(dtls, version, msg_type, body, selected=selected))
                if model is None:
                    self.assertEqual(content, body)
                    continue
                self.assertEqual(type(content).__name__, model)
                for key, value in values.items():
                    self.assertEqual(content[key], value, key)

    def test_a_certificate_entry_keeps_its_der_octets_and_extensions(self) -> None:
        from pcapkit.protocols.application.ssl.data import CertificateEntry, Extension

        body = vec(b'\x01', 1) + vec(vec(DER, 3) + vec(ext(18, vec(vec(b'\x01\x02')))), 3)
        content = self.round_trip(False, record(False, TLS12, CERT, body, selected=TLS13))
        self.assertEqual(content.certificate_request_context, b'\x01')
        (entry,) = content.certificate_list
        self.assertIsInstance(entry, CertificateEntry)
        self.assertEqual(entry.cert_data, DER)
        (extension,) = entry.extensions
        self.assertIsInstance(extension, Extension)
        self.assertEqual(int(extension.type), 18)

    def test_dtls_read_handshake_takes_the_version(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        message = dtls_message(CV, b'\x04\x03' + vec(b'sig'))
        self.assertEqual(DTLS.read_handshake(message).body.algorithm, 0x0403)
        self.assertIsNone(DTLS.read_handshake(dtls_message(CV, vec(b'sig')), version=DTLS10).body.algorithm)


class VersionTests(_Case):
    """A ``ServerHello`` sets the version of the messages after it in its record."""

    def test_a_hello_without_supported_versions_selects_its_own(self) -> None:
        body = vec(b'\x01', 1) + vec(vec(b'\x30\x00'))
        content = self.round_trip(False, record(False, TLS12, CR, body, legacy=TLS11))
        self.assertIsNone(content.supported_signature_algorithms)

    def test_a_hello_retry_request_selects_none(self) -> None:
        wire = tls_record(handshake(2, server_hello(TLS13, random=HRR_RANDOM))
                          + handshake(NST, (7).to_bytes(4, 'big') + vec(b'tt')))
        self.assertEqual(type(self.round_trip(False, wire)).__name__, 'NewSessionTicket')

    def test_a_message_before_the_hello_keeps_the_record_version(self) -> None:
        wire = tls_record(handshake(KU, b'\x01') + handshake(2, server_hello(TLS13)) + handshake(SHD, b''))
        with reported() as messages:
            parsed = self.protocol(False)(wire, len(wire))
        self.assertEqual(messages, [])
        first, _, last = parsed.info.content
        self.assertEqual(type(first.body).__name__, 'KeyUpdate')
        self.assertEqual(last.body, b'')


class NegotiatedTests(_Case):
    """A ``ServerHello`` selecting a version before TLS 1.3 leaves a type only TLS 1.3 defines after it its octets."""

    def test_a_type_only_tls_1_3_defines_stays_its_octets_after_an_earlier_version(self) -> None:
        cr12 = vec(b'\x01', 1) + vec(b'\x04\x03') + vec(b'')
        ncid = vec(vec(b'a', 1)) + b'\x00'
        only13 = [(KU, b'\x00'), (EOED, b''), (EE, vec(b'')), (CCERT, CCERT_BODY)]
        dtls13 = [(RCID, b'\x01'), (NCID, ncid), (KU, b'\x00'), (EE, vec(b''))]
        cases = [
            # (label, dtls, the ServerHello's selected and legacy versions, messages after it, their models)
            ('tls 1.2', False, None, TLS12, only13, [None] * 4),
            ('tls 1.1', False, None, TLS11, only13, [None] * 4),
            ('tls 1.3', False, TLS13, TLS12, only13,
             ['KeyUpdate', 'EndOfEarlyData', 'EncryptedExtensions', 'CompressedCertificate']),
            ('tls 1.2 shapes', False, None, TLS12, [(NST, (7).to_bytes(4, 'big') + vec(b'tt')),
                                                    (CERT, vec(vec(DER, 3), 3)), (CR, cr12)],
             ['NewSessionTicket', 'Certificate', 'CertificateRequest']),
            ('dtls 1.2', True, None, DTLS12, dtls13, [None] * 4),
            ('dtls 1.3', True, DTLS13, DTLS12, dtls13,
             ['RequestConnectionId', 'NewConnectionId', 'KeyUpdate', 'EncryptedExtensions']),
        ]
        for label, dtls, selected, legacy, messages, models in cases:
            with self.subTest(label):
                fragment = (dtls_message if dtls else handshake)(2, server_hello(selected, legacy=legacy))
                for seq, (msg_type, body) in enumerate(messages, 1):
                    fragment += dtls_message(msg_type, body, seq) if dtls else handshake(msg_type, body)
                wire = dtls_record(fragment) if dtls else tls_record(fragment)
                self.round_trip(dtls, wire)
                _, *bodies = (message.body for message in self.protocol(dtls)(wire, len(wire)).info.content)
                self.assertEqual([body if isinstance(body, bytes) else type(body).__name__ for body in bodies],
                                 [body if model is None else model for (_, body), model in zip(messages, models)])

    def test_a_hello_retry_request_or_no_hello_keeps_the_record_version(self) -> None:
        cases = [
            ('hello retry request', tls_record(handshake(2, server_hello(TLS13, random=HRR_RANDOM))
                                               + handshake(KU, b'\x00') + handshake(CCERT, CCERT_BODY))),
            ('no hello', tls_record(handshake(KU, b'\x00') + handshake(CCERT, CCERT_BODY))),
        ]
        for label, wire in cases:
            with self.subTest(label):
                self.assertEqual(type(self.round_trip(False, wire)).__name__, 'CompressedCertificate')


class LenientTests(_Case):
    """A body its structure does not read stays its octets, silently; a hello's fails its record."""

    def test_a_malformed_body_fails_its_record_only_if_strict(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        nst13 = (3600).to_bytes(4, 'big') + bytes(4) + vec(b'n', 1) + vec(b't') + vec(b'')
        cases = [
            # (label, dtls, the version a ServerHello before it selects, msg_type, body)
            ('certificate past its end', False, None, CERT, b'\x00\x00\x05\x00\x00'),
            ('hello_request with octets', False, None, HR, b'\x00'),
            ('certificate_verify with excess', False, None, CV, b'\x04\x03' + vec(b'sig') + b'\x00'),
            ('certificate_request odd algorithms', False, None, CR, vec(b'\x01', 1) + vec(b'\x04') + vec(b'')),
            ('key_update of two octets', False, None, KU, b'\x01\x00'),
            ('hello_verify_request with excess', True, None, HVR, b'\xfe\xff' + vec(b'c', 1) + b'\x00'),
            ('new_session_ticket with excess', False, None, NST, bytes(4) + vec(b't') + b'\x00'),
            ('new_session_ticket 1.3 with excess', False, TLS13, NST, nst13 + b'\x00'),
            ('end_of_early_data with octets', False, None, EOED, b'\x00'),
            ('request_connection_id with excess', True, None, RCID, b'\x03\x00'),
            ('new_connection_id with excess', True, None, NCID, vec(vec(b'ab', 1)) + b'\x01\x00'),
            ('certificate 1.3 with excess', False, TLS13, CERT, vec(b'', 1) + vec(vec(DER, 3) + vec(b''), 3) + b'\x00'),
            ('certificate_request with excess', False, None, CR,
             vec(b'\x01', 1) + vec(b'\x04\x03') + vec(b'') + b'\x00'),
            ('certificate_request 1.3 with excess', False, TLS13, CR, vec(b'', 1) + vec(b'') + b'\x00'),
        ]
        for label, dtls, selected, msg_type, body in cases:
            with self.subTest(label):
                if dtls:
                    wire = dtls_record(dtls_message(msg_type, body) + dtls_message(FIN, bytes(12), seq=1))
                else:
                    prefix = b'' if selected is None else handshake(2, server_hello(selected))
                    wire = tls_record(prefix + handshake(msg_type, body) + handshake(FIN, bytes(12)))
                with reported() as messages:
                    parsed = self.protocol(dtls)(wire, len(wire))
                self.assertEqual(messages, [])
                *_, first, last = parsed.info.content
                self.assertEqual(first.body, body)
                self.assertEqual(type(last.body).__name__, 'Finished')
                self.round_trip(dtls, wire)
        wire = tls_record(handshake(8, b'\x00') + handshake(FIN, bytes(12)))
        with self.assertRaisesRegex(ProtocolError, r'encrypted_extensions\.extensions'):
            self.protocol(False)(wire, len(wire))


class ConformTests(_Case):
    """A value its RFC refuses, or an engine flags, by engine."""

    def test_each_rule_by_engine(self) -> None:
        nst13 = (3600).to_bytes(4, 'big') + bytes(4) + vec(b'', 1)
        cases = [
            # (label, dtls, wire, pattern, behaviour by engine as ENGINES orders them)
            ('empty ticket', False, record(False, TLS12, NST, nst13 + vec(b'') + vec(b''), selected=TLS13),
             r': invalid new_session_ticket\.ticket: empty$', ('refuse', 'refuse', 'silent', 'silent')),
            ('ticket lifetime', False,
             record(False, TLS12, NST, (604801).to_bytes(4, 'big') + nst13[4:] + vec(b't') + vec(b''), selected=TLS13),
             r': invalid new_session_ticket\.ticket_lifetime: 604801, past 604800$',
             ('refuse', 'silent', 'silent', 'silent')),
            ('empty certificate', False, record(False, TLS12, CERT, vec(vec(b'', 3), 3)),
             r': invalid certificate\.certificate_list: an empty certificate$',
             ('refuse', 'refuse', 'silent', 'silent')),
            ('empty certificate 1.3', False, record(False, TLS12, CERT, vec(b'', 1) + vec(vec(b'', 3) + vec(b''), 3),
                                                     selected=TLS13),
             r': invalid certificate\.cert_data: empty$', ('refuse', 'refuse', 'silent', 'silent')),
            ('ssl 3.0 empty certificate_list', False, record(False, SSL30, CERT, vec(b'', 3)),
             r': invalid certificate\.certificate_list: empty$', ('refuse', 'silent', 'silent', 'silent')),
            ('tls 1.0 empty certificate_list', False, record(False, TLS10, CERT, vec(b'', 3)), '',
             ('silent',) * 4),
            ('empty certificate_types', False, record(False, TLS12, CR, vec(b'', 1) + vec(b'\x04\x03') + vec(b'')),
             r': invalid certificate_request\.certificate_types: empty$', ('refuse', 'refuse', 'silent', 'silent')),
            ('empty algorithms', False, record(False, TLS12, CR, vec(b'\x01', 1) + vec(b'') + vec(b'')),
             r': invalid certificate_request\.supported_signature_algorithms: empty$',
             ('refuse', 'refuse', 'silent', 'silent')),
            ('empty name', False, record(False, TLS12, CR, vec(b'\x01', 1) + vec(b'\x04\x03') + vec(vec(b''))),
             r': invalid certificate_request\.certificate_authorities: an empty name$',
             ('refuse', 'refuse', 'silent', 'silent')),
            ('tls 1.0 short authorities', False, record(False, TLS10, CR, vec(b'\x01', 1) + vec(b'')),
             r': invalid certificate_request\.certificate_authorities: shorter than 3 octets$',
             ('refuse', 'silent', 'silent', 'silent')),
            ('tls 1.1 empty authorities', False, record(False, TLS11, CR, vec(b'\x01', 1) + vec(b'')), '',
             ('silent',) * 4),
            ('request_update', False, record(False, TLS12, KU, b'\x02'),
             r': invalid key_update\.request_update: 2, neither 0 nor 1$', ('refuse', 'silent', 'silent', 'raw')),
            ('request_update 1.3', False, record(False, TLS12, KU, b'\x02', selected=TLS13),
             r': invalid key_update\.request_update: 2, neither 0 nor 1$',
             ('refuse', 'silent', 'silent', 'silent')),
            ('end_of_early_data', False, record(False, TLS12, EOED, b''), '', ('silent', 'silent', 'silent', 'raw')),
            ('long cookie', True, record(True, DTLS10, HVR, b'\xfe\xff' + vec(b'c' * 33, 1)),
             r': invalid hello_verify_request\.cookie: longer than 32 octets$', ('silent', 'warn', 'silent', 'silent')),
            ('request_connection_id', True, record(True, DTLS12, RCID, b'\x01'), '',
             ('silent', 'raw', 'silent', 'silent')),
            ('new_connection_id', True, record(True, DTLS12, NCID, vec(vec(b'a', 1)) + b'\x00'), '',
             ('silent', 'raw', 'silent', 'silent')),
        ]
        for label, dtls, wire, pattern, behaviours in cases:
            for engine, behaviour in zip(ENGINES, behaviours):
                with self.subTest(label, engine=engine), mimic(engine):
                    self.behaves(dtls, wire, pattern, behaviour)

    def test_each_companion_rule_by_engine(self) -> None:
        ccert = b'\x00\x01' + (100).to_bytes(3, 'big')
        cases = [
            # (label, dtls, wire, pattern, behaviour by engine as ENGINES orders them)
            ('empty client_certificate_request extensions', False, record(False, TLS12, CCR, vec(b'', 1) + vec(b'')),
             r': invalid client_certificate_request\.extensions: empty$', ('refuse', 'raw', 'silent', 'raw')),
            ('supported_groups in client_certificate_request', False,
             record(False, TLS12, CCR, vec(b'', 1) + vec(SIG_ALGS + ext(10, vec(b'\x00\x17')))),
             r'\] invalid placement: not specified for client_certificate_request$',
             ('refuse', 'raw', 'silent', 'raw')),
            ('status_request holding octets in client_certificate_request', False,
             record(False, TLS12, CCR, vec(b'', 1) + vec(SIG_ALGS + ext(5, b'\x01'))),
             r'\] invalid extension_data: not empty$', ('refuse', 'raw', 'silent', 'raw')),
            ('empty url_and_hash_list', False, record(False, TLS12, CURL, b'\x00' + vec(b'')),
             r': invalid certificate_url\.url_and_hash_list: empty$', ('refuse', 'silent', 'silent', 'silent')),
            ('empty url', False, record(False, TLS12, CURL, b'\x00' + vec(url_and_hash(b''))),
             r': invalid certificate_url\.url: empty$', ('refuse', 'silent', 'silent', 'silent')),
            ('padding', False, record(False, TLS12, CURL, b'\x00' + vec(url_and_hash(b'http://x', 0))),
             r': invalid certificate_url\.padding: 0, not 1$', ('refuse', 'silent', 'silent', 'raw')),
            ('certificate_url dtls', True, record(True, DTLS12, CURL, b'\x00' + vec(url_and_hash(b'http://x'))), '',
             ('silent', 'raw', 'silent', 'silent')),
            ('empty ocsp response', False, record(False, TLS12, CSTAT, b'\x01' + vec(b'', 3)),
             r': invalid certificate_status\.response: empty$', ('refuse', 'refuse', 'silent', 'silent')),
            ('empty ocsp_response_list', False, record(False, TLS12, CSTAT, b'\x02' + vec(b'', 3)),
             r': invalid certificate_status\.ocsp_response_list: empty$', ('raw', 'refuse', 'raw', 'raw')),
            ('empty supp_data', False, record(False, TLS12, SUPP, vec(b'', 3)),
             r': invalid supplemental_data\.supp_data: empty$', ('refuse', 'raw', 'silent', 'silent')),
            ('empty compressed_certificate_message', False,
             record(False, TLS12, CCERT, ccert + vec(b'', 3), selected=TLS13),
             r': invalid compressed_certificate\.compressed_certificate_message: empty$',
             ('refuse', 'refuse', 'silent', 'raw')),
            ('uncompressed_length 0', False,
             record(False, TLS12, CCERT, b'\x00\x01' + bytes(3) + vec(b'zz', 3), selected=TLS13),
             r': invalid compressed_certificate\.uncompressed_length: 0$', ('silent', 'warn', 'silent', 'raw')),
            ('compressed_certificate dtls', True, record(True, DTLS12, CCERT, CCERT_BODY, selected=DTLS13), '',
             ('silent', 'raw', 'silent', 'silent')),
            ('empty ekt_key_value', True, record(True, DTLS12, EKT, vec(b'') + vec(b's') + bytes(5)),
             r': invalid ekt_key\.ekt_key_value: empty$', ('refuse', 'raw', 'refuse', 'refuse')),
            ('long srtp_master_salt', True, record(True, DTLS12, EKT, vec(b'k') + vec(b's' * 257) + bytes(5)),
             r': invalid ekt_key\.srtp_master_salt: longer than 256 octets$', ('refuse', 'raw', 'refuse', 'refuse')),
        ]
        for label, dtls, wire, pattern, behaviours in cases:
            for engine, behaviour in zip(ENGINES, behaviours):
                with self.subTest(label, engine=engine), mimic(engine):
                    self.behaves(dtls, wire, pattern, behaviour)

    def test_a_rule_is_reported_once_after_the_quiet_read(self) -> None:
        wire = record(False, TLS12, KU, b'\x07')
        with reported() as messages:
            self.protocol(False)(wire, len(wire))
        self.assertEqual(len(messages), 1, messages)


class HeartbeatTests(_Case):
    """A heartbeat record decodes where it is cleartext (RFC 6520 section 4)."""

    def test_a_tls_heartbeat_decodes_where_it_leaves_its_padding(self) -> None:
        cases = [
            ('request', heartbeat(b'ping', 16), True),
            ('response', heartbeat(b'', 20, kind=2), True),
            ('short padding', heartbeat(b'ping', 15), False),
            ('unknown type', heartbeat(b'ping', 16, kind=3), False),
            ('payload past its end', b'\x01\x00\x30' + bytes(16), False),
            ('header cut short', b'\x01\x00', False),
        ]
        for engine in ENGINES:
            for label, fragment, decodes in cases:
                with self.subTest(label, engine=engine), mimic(engine):
                    content = self.round_trip(False, tls_record(fragment, content_type=HEARTBEAT))
                    if decodes and engine != 'scapy':
                        self.assertEqual(type(content).__name__, 'HeartbeatMessage')
                        self.assertEqual(content.type, fragment[0])
                        self.assertEqual(content.padding, fragment[3 + len(content.payload):])
                    else:
                        self.assertEqual(content, fragment)

    def test_a_short_padding_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.ssl.data import HeartbeatMessage
        from pcapkit.utilities.exceptions import ProtocolError

        message = HeartbeatMessage(type=1, payload=b'ping', padding=bytes(15))
        for dtls in (False, True):
            keywords = {'content_type': HEARTBEAT, 'version': DTLS12 if dtls else TLS12, 'content': message}
            if dtls:
                keywords.update(epoch=0, sequence_number=0)
            for engine in ENGINES:
                with self.subTest(dtls=dtls, engine=engine), mimic(engine):
                    pattern = r': invalid heartbeat\.padding: shorter than 16 octets$'
                    if engine is None or (dtls and engine in ('dpkt', 'scapy')):
                        with self.assertRaisesRegex(ProtocolError, pattern):
                            self.protocol(dtls).from_fields(**keywords)
                        continue
                    with reported() as messages:
                        built = self.protocol(dtls).from_fields(**keywords)
                    self.assertEqual(messages, [])
                    self.assertEqual(built.info.content, heartbeat(b'ping', 15))

    def test_a_dtls_heartbeat_decodes_in_epoch_0(self) -> None:
        short = dtls_record(heartbeat(b'hi', 15), content_type=HEARTBEAT)
        pattern = r': invalid heartbeat\.padding: shorter than 16 octets$'
        for engine, behaviour in zip(ENGINES, ('refuse', 'raw', 'refuse', 'refuse')):
            with self.subTest('short padding', engine=engine), mimic(engine):
                self.behaves(True, short, pattern, behaviour)
        cases = [
            ('epoch 0', dtls_record(heartbeat(b'hi', 16), content_type=HEARTBEAT), True),
            ('epoch 1', dtls_record(heartbeat(b'hi', 16), content_type=HEARTBEAT, epoch=1), False),
            ('payload past its end', dtls_record(b'\x01\x00\x30' + bytes(16), content_type=HEARTBEAT), False),
            ('unknown type', dtls_record(heartbeat(b'hi', 16, kind=0), content_type=HEARTBEAT), False),
        ]
        for label, wire, decodes in cases:
            with self.subTest(label):
                content = self.round_trip(True, wire)
                self.assertEqual(type(content).__name__ if decodes else content,
                                 'HeartbeatMessage' if decodes else wire[13:])


class AckTests(_Case):
    """A DTLS ACK record decodes where cleartext ``RecordNumber`` items tile it (RFC 9147 section 7)."""

    def test_an_ack_decodes_only_where_cleartext_items_tile_it(self) -> None:
        numbers = (2).to_bytes(8, 'big') + (5).to_bytes(8, 'big') + (3).to_bytes(8, 'big') + (0).to_bytes(8, 'big')
        content = self.round_trip(True, dtls_record(vec(numbers), content_type=ACK))
        self.assertEqual([(item.epoch, item.sequence_number) for item in content.record_numbers], [(2, 5), (3, 0)])
        cases = [
            ('not tiled', True, dtls_record(vec(bytes(15)), content_type=ACK)),
            ('length past its end', True, dtls_record(b'\x00\x20' + bytes(16), content_type=ACK)),
            ('epoch 1', True, dtls_record(vec(bytes(16)), content_type=ACK, epoch=1)),
            ('tls', False, tls_record(vec(bytes(16)), content_type=ACK)),
        ]
        for label, dtls, wire in cases:
            with self.subTest(label):
                self.assertIsInstance(self.round_trip(dtls, wire), bytes)

    def test_ekt_acks_each_dtls_version(self) -> None:
        for version in (DTLS10, DTLS12):
            with self.subTest(version=version):
                content = self.round_trip(True, dtls_record(vec((1).to_bytes(8, 'big') + bytes(8)), version, ACK))
                self.assertEqual([(item.epoch, item.sequence_number) for item in content.record_numbers], [(1, 0)])

    def test_an_empty_ack_by_engine(self) -> None:
        wire = dtls_record(vec(b''), content_type=ACK)
        pattern = r': invalid ack\.record_numbers: empty$'
        for engine, behaviour in zip(ENGINES, ('silent', 'warn', 'silent', 'silent')):
            with self.subTest(engine=engine), mimic(engine):
                self.assertEqual(self.behaves(True, wire, pattern, behaviour).record_numbers, ())


class CompanionBodyTests(_Case):
    """The messages RFC 9261, RFC 6066, RFC 4680, RFC 8879 and RFC 8870 define decode where they define them."""

    def test_each_body_reads_under_its_version(self) -> None:
        ccr = vec(b'\x01', 1) + vec(SIG_ALGS)
        url = b'\x01' + vec(url_and_hash(b'http://x') + url_and_hash(b'http://y'))
        status = b'\x01' + vec(DER, 3)
        supp = vec((0).to_bytes(2, 'big') + vec(b'abc') + (16386).to_bytes(2, 'big') + vec(b''), 3)
        cases = [
            # (label, dtls, record version, selected, body's msg_type, body, model, fields)
            ('client_certificate_request', False, TLS12, None, CCR, ccr, 'ClientCertificateRequest',
             {'certificate_request_context': b'\x01'}),
            ('client_certificate_request 1.3', False, TLS12, TLS13, CCR, ccr, 'ClientCertificateRequest', {}),
            ('client_certificate_request dtls', True, DTLS12, None, CCR, ccr, 'ClientCertificateRequest', {}),
            ('client_certificate_request 1.1', False, TLS11, None, CCR, ccr, None, {}),
            ('client_certificate_request dtls 1.0', True, DTLS10, None, CCR, ccr, None, {}),
            ('certificate_url', False, TLS12, None, CURL, url, 'CertificateURL', {'type': 1}),
            ('certificate_url 1.0', False, TLS10, None, CURL, url, 'CertificateURL', {}),
            ('certificate_url dtls 1.0', True, DTLS10, None, CURL, url, 'CertificateURL', {}),
            ('certificate_url ssl 3.0', False, SSL30, None, CURL, url, None, {}),
            ('certificate_url 1.3', False, TLS12, TLS13, CURL, url, None, {}),
            ('certificate_status', False, TLS12, None, CSTAT, status, 'CertificateStatus',
             {'status_type': 1, 'response': DER}),
            ('certificate_status ssl 3.0', False, SSL30, None, CSTAT, status, None, {}),
            ('certificate_status 1.3', False, TLS12, TLS13, CSTAT, status, None, {}),
            ('certificate_status ocsp_multi', False, TLS12, None, CSTAT, b'\x02' + vec(vec(DER, 3), 3), None, {}),
            ('certificate_status unassigned', False, TLS12, None, CSTAT, b'\x07' + vec(DER, 3), None, {}),
            ('supplemental_data', False, TLS12, None, SUPP, supp, 'SupplementalData', {}),
            ('supplemental_data dtls', True, DTLS12, None, SUPP, supp, 'SupplementalData', {}),
            ('supplemental_data 1.3', False, TLS12, TLS13, SUPP, supp, None, {}),
            ('compressed_certificate', False, TLS12, TLS13, CCERT, CCERT_BODY, 'CompressedCertificate',
             {'algorithm': 1, 'uncompressed_length': 100, 'compressed_certificate_message': b'zz'}),
            ('compressed_certificate dtls', True, DTLS12, DTLS13, CCERT, CCERT_BODY, 'CompressedCertificate', {}),
            ('compressed_certificate 1.1', False, TLS11, None, CCERT, CCERT_BODY, None, {}),
            ('ekt_key', True, DTLS12, None, EKT, EKT_BODY, 'EKTKey',
             {'ekt_key_value': b'k' * 16, 'srtp_master_salt': b's' * 14, 'ekt_spi': 7, 'ekt_ttl': 256}),
            ('ekt_key dtls 1.0', True, DTLS10, None, EKT, EKT_BODY, 'EKTKey', {}),
            ('ekt_key dtls 1.3', True, DTLS12, DTLS13, EKT, EKT_BODY, 'EKTKey', {}),
            ('ekt_key tls', False, TLS12, None, EKT, EKT_BODY, None, {}),
        ]
        for label, dtls, version, selected, msg_type, body, model, values in cases:
            with self.subTest(label):
                content = self.round_trip(dtls, record(dtls, version, msg_type, body, selected=selected))
                if model is None:
                    self.assertEqual(content, body)
                    continue
                self.assertEqual(type(content).__name__, model)
                for key, value in values.items():
                    self.assertEqual(content[key], value, key)

    def test_a_malformed_body_stays_its_octets_where_a_well_formed_one_decodes(self) -> None:
        url = b'\x00' + vec(url_and_hash(b'http://x'))
        supp = vec((0).to_bytes(2, 'big') + vec(b'abc'), 3)
        cases = [
            # (label, dtls, msg_type, a well-formed body, a malformed one)
            ('client_certificate_request with excess', False, CCR, vec(b'', 1) + vec(SIG_ALGS),
             vec(b'', 1) + vec(SIG_ALGS) + b'\x00'),
            ('certificate_url with excess', False, CURL, url, url + b'\x00'),
            ('certificate_url hash cut short', False, CURL, url, b'\x00' + vec(vec(b'http://x') + b'\x01' + bytes(19))),
            ('certificate_status with excess', False, CSTAT, b'\x01' + vec(DER, 3), b'\x01' + vec(DER, 3) + b'\x00'),
            ('supplemental_data with excess', False, SUPP, supp, supp + b'\x00'),
            ('supplemental_data entry past its end', False, SUPP, supp, vec(b'\x00\x00\x00\x05ab', 3)),
            ('compressed_certificate with excess', False, CCERT, CCERT_BODY, CCERT_BODY + b'\x00'),
            ('ekt_key with excess', True, EKT, EKT_BODY, EKT_BODY + b'\x00'),
        ]
        for label, dtls, msg_type, good, bad in cases:
            with self.subTest(label):
                self.assertNotIsInstance(self.round_trip(dtls, record(dtls, None, msg_type, good)), bytes)
                self.assertEqual(self.round_trip(dtls, record(dtls, None, msg_type, bad)), bad)

    def test_each_list_keeps_its_items(self) -> None:
        url = b'\x00' + vec(url_and_hash(b'http://x') + url_and_hash(b'http://y'))
        content = self.round_trip(False, record(False, TLS12, CURL, url))
        self.assertEqual([(item.url, item.padding, item.sha1_hash) for item in content.url_and_hash_list],
                         [(b'http://x', 1, bytes(20)), (b'http://y', 1, bytes(20))])
        supp = vec((0).to_bytes(2, 'big') + vec(b'abc') + (16386).to_bytes(2, 'big') + vec(b''), 3)
        content = self.round_trip(False, record(False, TLS12, SUPP, supp))
        self.assertEqual([(item.supp_data_type, item.data) for item in content.supp_data], [(0, b'abc'), (16386, b'')])

    def test_a_supplemental_data_type_reads_as_its_registry_member(self) -> None:
        from pcapkit.const.tls.supplemental_data_type import SupplementalDataType

        cases = [
            # (label, supp_data_type, the member's name)
            ('user_mapping_data', 0, 'user_mapping_data'),
            ('authz_data', 16386, 'authz_data'),
            ('unassigned', 1, 'Unassigned'),
            ('unassigned after authz_data', 16387, 'Unassigned'),
            ('private use', 65535, 'Reserved_for_Private_Use'),
        ]
        for label, code, name in cases:
            with self.subTest(label):
                supp = vec(code.to_bytes(2, 'big') + vec(b'abc'), 3)
                (entry,) = self.round_trip(False, record(False, TLS12, SUPP, supp)).supp_data
                self.assertIsInstance(entry.supp_data_type, SupplementalDataType)
                self.assertEqual((entry.supp_data_type.name, int(entry.supp_data_type)), (name, code))

    def test_a_client_certificate_request_reads_a_certificate_requests_extensions(self) -> None:
        from pcapkit.protocols.application.ssl.data import ServerNameList, SignatureSchemeList

        names = ext(0, vec(b'\x00' + vec(b'a.example')))
        content = self.round_trip(False, record(False, TLS12, CCR, vec(b'', 1) + vec(SIG_ALGS + names)))
        algorithms, server_name = content.extensions
        self.assertIsInstance(algorithms.data, SignatureSchemeList)
        self.assertIsInstance(server_name.data, ServerNameList)
        self.assertEqual(server_name.data.server_name_list[0].name, b'a.example')

    def test_an_ocsp_multi_status_reads_as_wireshark_reads_it(self) -> None:
        from pcapkit.protocols.application.ssl.data import OCSPResponseList

        body = b'\x02' + vec(vec(DER, 3) + vec(b'\x30\x00', 3), 3)
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                content = self.round_trip(False, record(False, TLS12, CSTAT, body))
                if engine != 'wireshark':
                    self.assertEqual(content, body)
                    continue
                self.assertIsInstance(content.response, OCSPResponseList)
                self.assertEqual(content.response.ocsp_response_list, (DER, b'\x30\x00'))

    def test_an_ssl_3_0_signature_has_no_length(self) -> None:
        bare, counted = record(False, SSL30, CV, b'sig-octets'), record(False, SSL30, CV, vec(b'sig'))
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                if engine in ('wireshark', 'scapy'):
                    self.assertEqual(self.round_trip(False, bare), b'sig-octets')
                    self.assertEqual(self.round_trip(False, counted).signature, b'sig')
                    continue
                self.assertEqual(self.round_trip(False, bare).signature, b'sig-octets')
                self.assertEqual(self.round_trip(False, counted).signature, vec(b'sig'))
                self.assertIsNone(self.round_trip(False, counted).algorithm)

    def test_each_enum_field_makes_from_an_enum_or_its_code(self) -> None:
        from pcapkit.const.tls.certificate_compression_algorithm import \
            CertificateCompressionAlgorithm as Enum_CertificateCompressionAlgorithm
        from pcapkit.const.tls.certificate_status_type import \
            CertificateStatusType as Enum_CertificateStatusType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.const.tls.supplemental_data_type import \
            SupplementalDataType as Enum_SupplementalDataType
        from pcapkit.protocols.application.ssl.data import (CertificateStatus,
                                                            CompressedCertificate, Handshake,
                                                            SupplementalData, SupplementalDataEntry)

        def supp(code: 'Any') -> 'SupplementalData':
            return SupplementalData(supp_data=(SupplementalDataEntry(supp_data_type=code, data=b'abc'),))

        cases = [
            ('certificate_status', HandshakeType.certificate_status, b'\x01' + vec(DER, 3),
             lambda code: CertificateStatus(status_type=code, response=DER), Enum_CertificateStatusType.ocsp),
            ('compressed_certificate', HandshakeType.compressed_certificate, CCERT_BODY,
             lambda code: CompressedCertificate(algorithm=code, uncompressed_length=100,
                                                compressed_certificate_message=b'zz'),
             Enum_CertificateCompressionAlgorithm.zlib),
            ('supplemental_data', HandshakeType.supplemental_data, vec(b'\x40\x02' + vec(b'abc'), 3), supp,
             Enum_SupplementalDataType.authz_data),
            ('supplemental_data private use', HandshakeType.supplemental_data, vec(b'\xff\x00' + vec(b'abc'), 3),
             supp, Enum_SupplementalDataType.get(0xff00)),
        ]
        for label, msg_type, body, model, member in cases:
            for code in (member, int(member)):
                with self.subTest(label, code=code):
                    built = self.protocol(False).from_fields(content_type=HANDSHAKE, version=TLS12, content=(
                        Handshake(msg_type=msg_type, length=0, body=model(code)),))
                    self.assertEqual(built.data, record(False, TLS12, int(msg_type), body))


class RegistryTests(_Case):
    """``SSL.__handshake__`` is a class-level registry, and ``register_tls_handshake`` its registrar."""

    def test_a_registered_pair_reads_and_makes_its_type(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.foundation.registry.protocols import register_tls_handshake
        from pcapkit.protocols.application.ssl.data import Finished
        from pcapkit.protocols.application.ssl.protocol import SSL
        from pcapkit.utilities.warnings import RegistryWarning

        def parser(msg_type: object, body: bytes, *, dtls: bool, version: int) -> object:  # pylint: disable=unused-argument
            return Finished(verify_data=body[::-1])

        def constructor(msg_type: object, data: 'Any', *, dtls: bool, version: int) -> bytes:  # pylint: disable=unused-argument
            return data.verify_data[::-1]

        shipped = dict(SSL.__handshake__)
        try:
            with self.assertWarnsRegex(RegistryWarning, r'already registered, overwriting'):
                register_tls_handshake(HandshakeType.finished, (parser, constructor))
            content = self.round_trip(False, record(False, TLS12, FIN, b'\x01\x02'))
            self.assertEqual(content.verify_data, b'\x02\x01')
            with self.assertWarnsRegex(RegistryWarning, r'already registered, overwriting'):
                register_tls_handshake(HandshakeType.finished, 'finished')
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                register_tls_handshake(HandshakeType.finished, 'finished')
                register_tls_handshake(HandshakeType.server_key_exchange, (parser, constructor))
            content = self.round_trip(False, record(False, TLS12, 12, b'\x01\x02'))
            self.assertEqual(content.verify_data, b'\x02\x01')
        finally:
            SSL.__handshake__.clear()
            SSL.__handshake__.update(shipped)
        self.assertEqual(dict(SSL.__handshake__), shipped)
        self.assertEqual(self.round_trip(False, record(False, TLS12, FIN, b'\x01\x02')).verify_data, b'\x01\x02')

    def test_the_registrar_refuses_what_it_cannot_register(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.foundation.registry.protocols import register_tls_handshake
        from pcapkit.protocols.application.ssl.protocol import SSL
        from pcapkit.utilities.exceptions import RegistryError

        shipped = dict(SSL.__handshake__)
        with self.assertRaises(RegistryError):
            register_tls_handshake(ExtensionType.server_name, 'finished')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'valid TLS handshake message parser'):
            register_tls_handshake(HandshakeType.finished, 'no_such_message')
        self.assertEqual(dict(SSL.__handshake__), shipped)

    def test_an_unregistered_type_stays_its_octets(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import SSL

        self.assertIsNone(SSL.__handshake__.get(12))
        self.assertEqual(SSL._lookup_registry(SSL.__handshake__, 12), 'unknown')  # pylint: disable=protected-access
        self.assertEqual(self.round_trip(False, record(False, TLS12, 12, b'\x03\x00\x17')), b'\x03\x00\x17')


class MakeTests(_Case):
    """A decoded body is written by its type's constructor, which refuses one it cannot write."""

    def test_a_companion_body_its_constructor_cannot_write_is_refused(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import (CertificateStatus, CertificateURL,
                                                            Handshake, OCSPResponseList,
                                                            SupplementalData, SupplementalDataEntry,
                                                            URLAndHash)
        from pcapkit.utilities.exceptions import ProtocolError

        def supp(code: 'Any') -> 'SupplementalData':
            return SupplementalData(supp_data=(SupplementalDataEntry(supp_data_type=code, data=b''),))

        cases = [
            ('supp_data_type by name', HandshakeType.supplemental_data, supp('authz_data'),
             r": invalid supplemental_data\.supp_data_type: 'authz_data'$"),
            ('supp_data_type past 16 bits', HandshakeType.supplemental_data, supp(0x10000),
             r': invalid supplemental_data\.supp_data_type: 65536$'),
            ('short hash', HandshakeType.certificate_url,
             CertificateURL(type=0, url_and_hash_list=(URLAndHash(url=b'x', padding=1, sha1_hash=bytes(19)),)),
             r'\[Handshake .*\] certificate_url\.SHA1Hash of 19 octets, not 20$'),
            ('ocsp of a list', HandshakeType.certificate_status,
             CertificateStatus(status_type=1, response=OCSPResponseList(ocsp_response_list=(DER,))),
             r'\[Handshake .*\] no response structure for status type 1$'),
            ('unassigned status type', HandshakeType.certificate_status,
             CertificateStatus(status_type=7, response=DER),
             r'\[Handshake .*\] no response structure for status type 7$'),
        ]
        for label, msg_type, body, pattern in cases:
            with self.subTest(label), self.assertRaisesRegex(ProtocolError, pattern):
                self.protocol(False).from_fields(content_type=HANDSHAKE, version=TLS12, content=(
                    Handshake(msg_type=msg_type, length=0, body=body),))

    def test_a_body_its_constructor_cannot_write_is_refused(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Finished, Handshake
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [
            ('no constructor', HandshakeType.server_key_exchange,
             r'\[Handshake .*\] no constructor for Finished; pass the raw octets instead$'),
            ('another model', HandshakeType.certificate, r'\[Handshake .*\] no constructor for Finished$'),
        ]
        for label, msg_type, pattern in cases:
            with self.subTest(label), self.assertRaisesRegex(ProtocolError, pattern):
                self.protocol(False).from_fields(content_type=HANDSHAKE, version=TLS12, content=(
                    Handshake(msg_type=msg_type, length=0, body=Finished(verify_data=b'x')),))


if __name__ == '__main__':
    unittest.main()
