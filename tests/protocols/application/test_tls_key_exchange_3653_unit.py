# -*- coding: utf-8 -*-
"""A ``ServerKeyExchange`` and a ``ClientKeyExchange`` decode by the key exchange of the cipher suite a
``ServerHello`` before them in their record selects (#3653).

RFC 5246, sections 7.4.3 and 7.4.7, give the finite-field Diffie-Hellman and RSA structures, RFC 8422,
sections 5.4 and 5.7, the elliptic-curve ones, and RFC 4279, sections 2 to 4, and RFC 5489, section 2,
the PSK ones. SSL 3.0 defines the RSA and finite-field exchanges alone (RFC 6101, section 5.6.3); its
signature has the 2-octet length OpenSSL 1.0.2's ``ssl3_get_key_exchange`` reads (#3675), and many
SSL 3.0 implementations write an encrypted pre-master secret with no length bytes (RFC 5246, section
7.4.7.1); a version before TLS 1.2 signs with no algorithm (RFC 4346, section 4.7). A message stays
its octets with no such ``ServerHello``,
as a captured ``ClientKeyExchange`` always does, no record carrying it with the ``ServerHello``,
under a suite of no exchange here or a version that defines none, and where its structure does not
tile it.

The engine cases follow ``epan/dissectors/packet-tls-utils.c`` of Wireshark, Scapy 2.8.0's
``scapy/layers/tls`` and dpkt 1.9.8's ``dpkt/ssl.py``: Wireshark lists no ARIA suite and reads an
explicit ``dh_Yc`` alone, and Scapy reads the suites it makes a key exchange usable for and keeps a
``ServerKeyExchange`` as ``Raw`` where it loads no key from it. Neither dpkt nor Scapy dissects DTLS.
Every case builds its octets in memory.

"""
from __future__ import annotations

import importlib.util
import logging
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, collect_protocol_warnings, mimic, skip_unless_pinned
from tests.protocols.application._tls import HRR_RANDOM, ext, handshake, vec

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): pure-Python record checks under a process variable.
__tier__ = 'LATEST'

#: Whether |cryptography| is installed, which Scapy loads a key with.
HAS_CRYPTOGRAPHY = importlib.util.find_spec('cryptography') is not None

#: The handshake content type (RFC 5246, section 6.2.1).
HANDSHAKE = 22
#: Legacy versions of SSL 3.0 and TLS 1.0 to 1.2, and of DTLS 1.0 and 1.2.
SSL30, TLS10, TLS11, TLS12 = 0x0300, 0x0301, 0x0302, 0x0303
DTLS10, DTLS12 = 0xFEFF, 0xFEFD
#: The ``supported_versions`` value of TLS 1.3.
TLS13 = 0x0304
#: Handshake message codes (RFC 5246, section 7.4).
SH, SKE, CV, CKE = 2, 12, 15, 16

#: Cipher suites of each key exchange (the TLS Cipher Suites registry).
RSA, DH_RSA, DHE_DSS, DHE_RSA, DH_ANON = 0x009C, 0x00A0, 0x00A2, 0x009E, 0x00A6
ECDHE_ECDSA, ECDHE_RSA, ECDH_ANON = 0xC02B, 0xC02F, 0xC018
PSK, DHE_PSK, RSA_PSK, ECDHE_PSK = 0x00A8, 0x00AA, 0x00AC, 0xC035
#: SSL 3.0's RSA, DHE_RSA and DH_anon suites with 3DES (RFC 6101, appendix A.6).
SSL_RSA, SSL_DHE_RSA, SSL_DH_ANON = 0x000A, 0x0016, 0x001B
#: An ECDHE_RSA suite of ARIA (RFC 6209) and of Camellia GCM (RFC 6367), ECCPWD's AES-128 GCM one
#: (RFC 8492) and TLS 1.3's AES-128 GCM one.
ARIA, CAMELLIA_GCM, ECCPWD, TLS13_SUITE = 0xC04C, 0xC08A, 0xC0B0, 0x1301
#: The engines a value is checked under, :data:`None` being unset.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: The 1536-bit MODP group of RFC 3526, section 2, and a public value on it.
P = bytes.fromhex(
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD'
    'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F'
    '83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF')
Y = b'\x05' * 8
#: The generator of ``secp256r1`` (SEC 2, section 2.4.2), uncompressed: a point on the curve.
POINT = bytes.fromhex(
    '046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296'
    '4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5')
#: A ``ServerDHParams`` and a ``ServerECDHParams`` of ``secp256r1`` (``named_curve`` 3, group 23).
DHP = vec(P) + vec(b'\x02') + vec(Y)
ECP = b'\x03\x00\x17' + vec(POINT, 1)
#: A TLS 1.2 ``digitally-signed`` element of ``rsa_pkcs1_sha256``, its signature, and an encrypted
#: pre-master secret.
SIG = b's' * 8
SIGNED = b'\x04\x01' + vec(SIG)
EPMS = b'e' * 16
#: What Scapy does with a point it imports no key from: ``Raw`` with |cryptography|, else nothing.
NO_KEY = 'raw' if HAS_CRYPTOGRAPHY else 'silent'


def server_hello(suite: int, *, legacy: int = TLS12, selected: 'Optional[int]' = None,
                 random: bytes = b'\x11' * 32) -> bytes:
    """A ``ServerHello`` body of ``legacy`` version selecting ``suite``, and ``selected`` where given."""
    extensions = b'' if selected is None else ext(43, selected.to_bytes(2, 'big'))
    return legacy.to_bytes(2, 'big') + random + vec(b'', 1) + suite.to_bytes(2, 'big') + b'\x00' + vec(extensions)


def dtls_message(msg_type: int, body: bytes, seq: int = 0) -> bytes:
    """An unfragmented DTLS handshake message of ``msg_type`` carrying ``body``."""
    length = len(body).to_bytes(3, 'big')
    return bytes([msg_type]) + length + seq.to_bytes(2, 'big') + bytes(3) + length + body


def record(msg_type: int, body: bytes, suite: 'Optional[int]' = None, *, version: int = TLS12, dtls: bool = False,
           selected: 'Optional[int]' = None, random: bytes = b'\x11' * 32) -> bytes:
    """A record of ``version`` carrying one message, after a ``ServerHello`` selecting ``suite`` where given."""
    fragment = b''
    if suite is not None:
        hello = server_hello(suite, legacy=version, selected=selected, random=random)
        fragment = dtls_message(SH, hello) if dtls else handshake(SH, hello)
    fragment += dtls_message(msg_type, body, 1) if dtls else handshake(msg_type, body)
    if dtls:
        return bytes([HANDSHAKE]) + version.to_bytes(2, 'big') + bytes(2) + (1).to_bytes(6, 'big') + vec(fragment)
    return bytes([HANDSHAKE]) + version.to_bytes(2, 'big') + vec(fragment)


def ske(hint: 'Optional[bytes]' = None, params: 'Any' = None, algorithm: 'Optional[int]' = None,
        signature: 'Optional[bytes]' = None) -> 'Any':
    """A decoded ``ServerKeyExchange``."""
    from pcapkit.protocols.application.ssl.data import ServerKeyExchange

    return ServerKeyExchange(psk_identity_hint=hint, params=params, algorithm=algorithm, signature=signature)


def cke(identity: 'Optional[bytes]' = None, secret: 'Optional[bytes]' = None, dh_yc: 'Optional[bytes]' = None,
        ecdh_yc: 'Optional[bytes]' = None) -> 'Any':
    """A decoded ``ClientKeyExchange``."""
    from pcapkit.protocols.application.ssl.data import ClientKeyExchange

    return ClientKeyExchange(psk_identity=identity, pre_master_secret=secret, dh_yc=dh_yc, ecdh_yc=ecdh_yc)


def dh() -> 'Any':
    """The ``ServerDHParams`` of :data:`DHP`."""
    from pcapkit.protocols.application.ssl.data import ServerDHParams

    return ServerDHParams(dh_p=P, dh_g=b'\x02', dh_ys=Y)


def ec() -> 'Any':
    """The ``ServerECDHParams`` of :data:`ECP`."""
    from pcapkit.protocols.application.ssl.data import ServerECDHParams

    return ServerECDHParams(named_curve=23, public=POINT)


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

    def round_trip(self, dtls: bool, wire: bytes) -> 'Any':
        """Parse ``wire`` silently, rebuild and construct it exactly and silently, and return its last body."""
        with collect_protocol_warnings() as messages:
            parsed = self.protocol(dtls)(wire, len(wire))
            self.assertEqual(parsed.data, wire)
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
            self.assertEqual(self.protocol(dtls).from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages, [])
        return parsed.info.content[-1].body

    def behaves(self, dtls: bool, wire: bytes, pattern: str, behaviour: str) -> 'Any':
        """Check ``wire`` under the current engine: ``'refuse'`` warns on a parse and a rebuild and is
        refused on a construction, ``'silent'`` and ``'raw'`` report nothing, the last keeping the body
        its octets. Return the body."""
        from pcapkit.utilities.exceptions import ProtocolError

        if behaviour in ('silent', 'raw'):
            body = self.round_trip(dtls, wire)
            self.assertEqual(isinstance(body, bytes), behaviour == 'raw', body)
            return body
        with collect_protocol_warnings() as messages:
            parsed = self.protocol(dtls)(wire, len(wire))
        self.assertEqual(parsed.data, wire)
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        with collect_protocol_warnings() as again:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
        self.assertEqual(again, messages)
        with self.assertRaisesRegex(ProtocolError, pattern):
            self.protocol(dtls).from_fields(**self.fields(parsed.info))
        return parsed.info.content[-1].body


class ReadTests(_Case):
    """Each key exchange reads its structure, in TLS and in DTLS."""

    def test_each_key_exchange_reads_its_structure(self) -> None:
        cases = [
            ('dhe_rsa', DHE_RSA, SKE, DHP + SIGNED, ske(params=dh(), algorithm=0x0401, signature=SIG)),
            ('dhe_dss', DHE_DSS, SKE, DHP + SIGNED, ske(params=dh(), algorithm=0x0401, signature=SIG)),
            ('dh_anon', DH_ANON, SKE, DHP, ske(params=dh())),
            ('ecdhe_rsa', ECDHE_RSA, SKE, ECP + SIGNED, ske(params=ec(), algorithm=0x0401, signature=SIG)),
            ('ecdhe_ecdsa', ECDHE_ECDSA, SKE, ECP + SIGNED, ske(params=ec(), algorithm=0x0401, signature=SIG)),
            ('ecdh_anon', ECDH_ANON, SKE, ECP, ske(params=ec())),
            ('psk', PSK, SKE, vec(b'hint'), ske(hint=b'hint')),
            ('rsa_psk, an empty hint', RSA_PSK, SKE, vec(b''), ske(hint=b'')),
            ('dhe_psk', DHE_PSK, SKE, vec(b'hint') + DHP, ske(hint=b'hint', params=dh())),
            ('ecdhe_psk', ECDHE_PSK, SKE, vec(b'hint') + ECP, ske(hint=b'hint', params=ec())),
            ('rsa', RSA, CKE, vec(EPMS), cke(secret=EPMS)),
            ('dh_rsa', DH_RSA, CKE, vec(Y), cke(dh_yc=Y)),
            ('dh_rsa, implicit', DH_RSA, CKE, b'', cke()),
            ('dhe_rsa', DHE_RSA, CKE, vec(Y), cke(dh_yc=Y)),
            ('ecdhe_rsa', ECDHE_RSA, CKE, vec(POINT, 1), cke(ecdh_yc=POINT)),
            ('ecdh_anon', ECDH_ANON, CKE, vec(POINT, 1), cke(ecdh_yc=POINT)),
            ('psk', PSK, CKE, vec(b'id'), cke(identity=b'id')),
            ('rsa_psk', RSA_PSK, CKE, vec(b'id') + vec(EPMS), cke(identity=b'id', secret=EPMS)),
            ('dhe_psk', DHE_PSK, CKE, vec(b'id') + vec(Y), cke(identity=b'id', dh_yc=Y)),
            ('ecdhe_psk', ECDHE_PSK, CKE, vec(b'id') + vec(POINT, 1), cke(identity=b'id', ecdh_yc=POINT)),
        ]
        for label, suite, msg_type, body, expected in cases:
            for dtls, version in ((False, TLS12), (True, DTLS12)):
                with self.subTest(label, message=msg_type, dtls=dtls):
                    self.assertEqual(self.round_trip(dtls, record(msg_type, body, suite, version=version, dtls=dtls)),
                                     expected)

    def test_the_signature_follows_the_version(self) -> None:
        """SSL 3.0 writes it with its length too (#3675), a version before TLS 1.2 and DTLS 1.2 with no
        algorithm."""
        cases = [
            (False, SSL30, SSL_DHE_RSA, DHP + vec(SIG), None),
            (False, TLS10, DHE_RSA, DHP + vec(SIG), None),
            (False, TLS11, DHE_RSA, DHP + vec(SIG), None),
            (False, TLS12, DHE_RSA, DHP + SIGNED, 0x0401),
            (True, DTLS10, DHE_RSA, DHP + vec(SIG), None),
            (True, DTLS12, DHE_RSA, DHP + SIGNED, 0x0401),
        ]
        for dtls, version, suite, body, algorithm in cases:
            with self.subTest(version=hex(version)):
                self.assertEqual(self.round_trip(dtls, record(SKE, body, suite, version=version, dtls=dtls)),
                                 ske(params=dh(), algorithm=algorithm, signature=SIG))

    def test_an_ssl_3_0_pre_master_secret_has_no_length(self) -> None:
        for version, suite, body in ((SSL30, SSL_RSA, EPMS), (TLS10, RSA, vec(EPMS))):
            with self.subTest(version=hex(version)):
                self.assertEqual(self.round_trip(False, record(CKE, body, suite, version=version)), cke(secret=EPMS))

    def test_ssl_3_0_reads_its_own_key_exchanges(self) -> None:
        self.assertEqual(self.round_trip(False, record(SKE, DHP, SSL_DH_ANON, version=SSL30)), ske(params=dh()))
        self.assertEqual(self.round_trip(False, record(CKE, vec(Y), SSL_DHE_RSA, version=SSL30)), cke(dh_yc=Y))


class RawTests(_Case):
    """A message whose structure no ``ServerHello`` in its record selects stays its octets, silently."""

    def test_each_case_stays_its_octets(self) -> None:
        cases = [
            ('no ServerHello', record(SKE, ECP + SIGNED)),
            ('no ServerHello, a ClientKeyExchange', record(CKE, vec(POINT, 1))),
            ('a HelloRetryRequest', record(SKE, ECP + SIGNED, ECDHE_RSA, selected=TLS13, random=HRR_RANDOM)),
            ('TLS 1.3', record(SKE, ECP + SIGNED, ECDHE_RSA, selected=TLS13)),
            ('a TLS 1.3 suite', record(CKE, vec(POINT, 1), TLS13_SUITE)),
            ('a suite of no exchange here', record(SKE, ECP + SIGNED, ECCPWD)),
            ('ECDHE under SSL 3.0', record(SKE, ECP + SIG, ECDHE_RSA, version=SSL30)),
            ('PSK under SSL 3.0', record(CKE, vec(b'id'), PSK, version=SSL30)),
            ('rsa sends none', record(SKE, vec(b'm') + vec(b'\x03') + SIGNED, RSA)),
            ('dh_rsa sends none', record(SKE, DHP, DH_RSA)),
            ('explicit_prime', record(SKE, b'\x01' + bytes(8) + SIGNED, ECDHE_RSA)),
            ('octets past the structure', record(SKE, DHP + b'\x00', DH_ANON)),
            ('a structure past the body', record(SKE, DHP[:-1], DH_ANON)),
            ('octets past a ClientKeyExchange', record(CKE, vec(POINT, 1) + b'\x00', ECDHE_RSA)),
            ('a pre-master secret past the body', record(CKE, vec(EPMS)[:-1], RSA)),
        ]
        for label, wire in cases:
            with self.subTest(label):
                body = self.round_trip(False, wire)
                self.assertIsInstance(body, bytes)
                self.assertTrue(wire.endswith(body))

    def test_the_suite_does_not_carry_to_the_next_record(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = record(SH, server_hello(ECDHE_RSA)) + record(SKE, ECP + SIGNED)
        parsed = TLS(wire, len(wire))
        self.assertEqual(parsed.data, wire)
        self.assertEqual(parsed.payload.info.content[0].body, ECP + SIGNED)  # type: ignore[attr-defined]


class ConformTests(_Case):
    """A value its RFC refuses, or an engine reads otherwise, by engine."""

    def test_each_value_by_engine(self) -> None:
        empty = r': invalid server_key_exchange\.{}: empty$'
        cases = [
            # (label, dtls, wire, pattern, behaviour by engine as ENGINES orders them)
            ('empty dh_p', False, record(SKE, vec(b'') + vec(b'\x02') + vec(Y) + SIGNED, DHE_RSA),
             empty.format('dh_p'), ('refuse', 'silent', 'silent', 'raw')),
            ('empty dh_g', False, record(SKE, vec(P) + vec(b'') + vec(Y) + SIGNED, DHE_RSA),
             empty.format('dh_g'), ('refuse', 'silent', 'silent', 'raw')),
            ('empty dh_Ys', False, record(SKE, vec(P) + vec(b'\x02') + vec(b'') + SIGNED, DHE_RSA),
             empty.format('dh_Ys'), ('refuse', 'silent', 'silent', 'raw')),
            ('empty point', False, record(SKE, b'\x03\x00\x17' + vec(b'', 1) + SIGNED, ECDHE_RSA),
             empty.format('point'), ('refuse', 'silent', 'silent', 'raw')),
            ('empty dh_p of a suite Scapy reads none of', False, record(SKE, vec(b'hint') + vec(b'') + DHP[len(vec(P)):],
                                                                        DHE_PSK),
             empty.format('dh_p'), ('refuse', 'silent', 'silent', 'raw')),
            ('empty dh_Yc', False, record(CKE, vec(b''), DHE_RSA),
             r': invalid client_key_exchange\.dh_Yc: empty$', ('refuse', 'silent', 'silent', 'silent')),
            ('empty ecdh_Yc', False, record(CKE, vec(b'', 1), ECDHE_RSA),
             r': invalid client_key_exchange\.ecdh_Yc: empty$', ('refuse', 'silent', 'silent', 'silent')),
            ('an implicit dh_public', False, record(CKE, b'', DHE_RSA), '', ('silent', 'raw', 'silent', 'silent')),
            ('an ARIA suite', False, record(SKE, ECP + SIGNED, ARIA), '', ('silent', 'raw', 'silent', 'raw')),
            ('an ARIA suite, a ClientKeyExchange', False, record(CKE, vec(POINT, 1), ARIA), '',
             ('silent', 'raw', 'silent', 'raw')),
            ('a Camellia GCM suite', False, record(SKE, ECP + SIGNED, CAMELLIA_GCM), '',
             ('silent', 'silent', 'silent', 'raw')),
            ('a DHE_DSS suite', False, record(SKE, DHP + SIGNED, DHE_DSS), '', ('silent', 'silent', 'silent', 'raw')),
            ('a PSK suite', False, record(SKE, vec(b'hint'), PSK), '', ('silent', 'silent', 'silent', 'raw')),
            ('an rsa suite', False, record(CKE, vec(EPMS), RSA), '', ('silent', 'silent', 'silent', 'raw')),
            ('a dh_p under 512 bits', False, record(SKE, vec(b'p' * 4) + vec(b'\x02') + vec(Y) + SIGNED, DHE_RSA),
             '', ('silent', 'silent', 'silent', 'raw')),
            ('a dh_p of 512 bits, no prime, as OpenSSL is not followed', False,
             record(SKE, vec(b'\x80' + b'\x00' * 62 + b'\x01') + vec(b'\x02') + vec(Y) + SIGNED, DHE_RSA), '',
             ('silent',) * 4),
            ('a dh_g under 2', False, record(SKE, vec(P) + vec(b'\x00\x01') + vec(Y) + SIGNED, DHE_RSA),
             '', ('silent', 'silent', 'silent', 'raw')),
            ('a point off its curve', False, record(SKE, b'\x03\x00\x17' + vec(b'\x04' + b'P' * 64, 1) + SIGNED,
                                                    ECDHE_RSA),
             '', ('silent', 'silent', 'silent', NO_KEY)),
            ('a key Scapy loads', False, record(SKE, DHP + SIGNED, DHE_RSA), '', ('silent',) * 4),
            ('DTLS empty dh_p', True, record(SKE, vec(b'') + vec(b'\x02') + vec(Y) + SIGNED, DHE_RSA, version=DTLS12,
                                             dtls=True),
             empty.format('dh_p'), ('refuse', 'silent', 'refuse', 'refuse')),
            ('DTLS an ARIA suite', True, record(SKE, ECP + SIGNED, ARIA, version=DTLS12, dtls=True), '',
             ('silent', 'raw', 'silent', 'silent')),
            ('DTLS a Camellia GCM suite', True, record(SKE, ECP + SIGNED, CAMELLIA_GCM, version=DTLS12, dtls=True),
             '', ('silent',) * 4),
            ('DTLS an rsa suite', True, record(CKE, vec(EPMS), RSA, version=DTLS12, dtls=True), '', ('silent',) * 4),
        ]
        for label, dtls, wire, pattern, behaviours in cases:
            for engine, behaviour in zip(ENGINES, behaviours):
                with self.subTest(label, engine=engine), mimic(engine):
                    self.behaves(dtls, wire, pattern, behaviour)

    def test_an_ssl_3_0_signature_has_its_length_by_engine(self) -> None:
        """Every engine reads the 2-octet length, as OpenSSL 1.0.2's ``ssl3_get_key_exchange`` and
        ``ssl3_get_cert_verify``, Wireshark's ``ssl_dissect_digitally_signed`` and Scapy's
        ``SigLenField`` do (#3675); a signature with none leaves the body its octets."""
        signature = bytes(range(128))
        counted, bare = b'\x00\x80' + signature, signature
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                self.assertEqual(self.round_trip(False, record(SKE, DHP + counted, SSL_DHE_RSA, version=SSL30)),
                                 ske(params=dh(), signature=signature))
                self.assertEqual(self.round_trip(False, record(SKE, DHP + bare, SSL_DHE_RSA, version=SSL30)),
                                 DHP + bare)
                verify = self.round_trip(False, record(CV, counted, version=SSL30))
                self.assertEqual((verify.algorithm, verify.signature), (None, signature))


class MakeTests(_Case):
    """Fields make the structure a parse reads, and a constructor refuses a body it cannot write."""

    def test_fields_make_what_a_parse_reads(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = record(SH, server_hello(ECDHE_PSK))
        hello = TLS(wire, len(wire)).info.content[0]
        for msg_type, body, wire in ((HandshakeType.server_key_exchange, ske(hint=b'h', params=ec()),
                                      vec(b'h') + ECP),
                                     (int(HandshakeType.client_key_exchange), cke(identity=b'i', ecdh_yc=POINT),
                                      vec(b'i') + vec(POINT, 1))):
            with self.subTest(msg_type=msg_type):
                made = TLS.from_fields(content_type=HANDSHAKE, version=TLS12,
                                       content=(hello, Handshake(msg_type=msg_type, length=0, body=body)))
                self.assertEqual(made.data, record(int(msg_type), wire, ECDHE_PSK))
                self.assertEqual(made.info.content[1].body, body)

    def test_an_ssl_3_0_signature_is_made_with_its_length(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import CertificateVerify, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        signature = bytes(range(128))
        wire = record(SH, server_hello(SSL_DHE_RSA, legacy=SSL30), version=SSL30)
        hello = TLS(wire, len(wire)).info.content[0]
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                made = TLS.from_fields(content_type=HANDSHAKE, version=SSL30, content=(
                    hello, Handshake(msg_type=HandshakeType.server_key_exchange, length=0,
                                     body=ske(params=dh(), signature=signature))))
                self.assertEqual(made.data, record(SKE, DHP + b'\x00\x80' + signature, SSL_DHE_RSA, version=SSL30))
                made = TLS.from_fields(content_type=HANDSHAKE, version=SSL30, content=(
                    Handshake(msg_type=HandshakeType.certificate_verify, length=0,
                              body=CertificateVerify(algorithm=None, signature=signature)),))
                self.assertEqual(made.data, record(CV, b'\x00\x80' + signature, version=SSL30))

    def test_with_no_server_hello_a_made_message_reads_back_as_its_octets(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        made = TLS.from_fields(content_type=HANDSHAKE, version=TLS12, content=(
            Handshake(msg_type=HandshakeType.server_key_exchange, length=0, body=ske(params=dh())),))
        self.assertEqual(made.data, record(SKE, DHP))
        self.assertEqual(made.info.content[0].body, DHP)

    def test_a_body_its_constructor_cannot_write_is_refused(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.utilities.exceptions import ProtocolError

        for msg_type, body, name in ((HandshakeType.server_key_exchange, cke(), 'ClientKeyExchange'),
                                     (HandshakeType.client_key_exchange, ske(), 'ServerKeyExchange')):
            with self.subTest(msg_type=msg_type), \
                    self.assertRaisesRegex(ProtocolError, rf'\[Handshake .*\] no constructor for {name}$'):
                self.protocol(False).from_fields(content_type=HANDSHAKE, version=TLS12, content=(
                    Handshake(msg_type=msg_type, length=0, body=body),))

    def test_a_dtls_fragment_is_read_by_the_suite_before_it(self) -> None:
        """A fragment made from its decoded message is held to the rules the whole one is (#3403)."""
        from pcapkit.protocols.application.dtls.data import DTLSHandshake
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import ServerDHParams
        from pcapkit.utilities.exceptions import ProtocolError

        wire = record(SH, server_hello(DHE_RSA, legacy=DTLS12), version=DTLS12, dtls=True)
        hello = DTLS(wire, len(wire)).info.content[0]
        empty = vec(b'') + vec(b'\x02') + vec(Y) + SIGNED
        for body, params in ((DHP + SIGNED, dh()), (empty, ServerDHParams(dh_p=b'', dh_g=b'\x02', dh_ys=Y))):
            message = DTLSHandshake(msg_type=SKE, length=len(body), body=ske(params=params, algorithm=0x0401,
                                                                             signature=SIG),
                                    message_seq=1, fragment_offset=0, fragment_length=10, is_fragmented=True)
            with self.subTest(empty=not params.dh_p):
                with collect_protocol_warnings() as messages:
                    if params.dh_p:
                        made = DTLS.from_fields(content_type=HANDSHAKE, version=DTLS12, epoch=0, sequence_number=1,
                                                content=(hello, message))
                        self.assertEqual(made.info.content[1].body, body[:10])
                    else:
                        with self.assertRaisesRegex(ProtocolError, r': invalid server_key_exchange\.dh_p: empty$'):
                            DTLS.from_fields(content_type=HANDSHAKE, version=DTLS12, epoch=0, sequence_number=1,
                                             content=(hello, message))
                self.assertEqual(messages, [])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads the suites and the cases as the mimic does."""

    def setUp(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.layers.tls import record as _  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)
        if not HAS_CRYPTOGRAPHY:
            self.skipTest('cryptography not installed, so Scapy dissects no TLS record')
        logger = logging.getLogger('scapy')
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.CRITICAL)  # its unusable-suite warnings, which pcapkit does not mirror

    def test_the_suites_scapy_reads(self) -> None:
        from scapy.layers.tls.crypto.suites import _tls_cipher_suites_cls

        from pcapkit.protocols.application.ssl.const import (_KEY_EXCHANGES,
                                                             _SCAPY_KEY_EXCHANGE_SUITES)

        kinds = {'KX_DHE_RSA', 'KX_DHE_RSA_EXPORT', 'KX_DH_anon', 'KX_DH_anon_EXPORT', 'KX_ECDHE_ECDSA',
                 'KX_ECDHE_RSA', 'KX_ECDH_anon'}
        usable = {suite for suite, cls in _tls_cipher_suites_cls.items()
                  if getattr(cls, 'usable', False) and cls.kx_alg is not None and cls.kx_alg.__name__ in kinds}
        self.assertEqual(sorted(usable & set(_KEY_EXCHANGES)), sorted(_SCAPY_KEY_EXCHANGE_SUITES))

    def test_scapy_keeps_the_octets_the_mimic_keeps(self) -> None:
        from scapy.layers.tls.record import TLS as ScapyTLS
        from scapy.packet import Raw

        from pcapkit.protocols.application.tls.protocol import TLS

        wires = [
            record(SKE, DHP + SIGNED, DHE_RSA), record(SKE, ECP + SIGNED, ECDHE_RSA), record(SKE, ECP, ECDH_ANON),
            record(SKE, DHP, DH_ANON), record(SKE, DHP + SIGNED, DHE_DSS), record(SKE, vec(b'hint'), PSK),
            record(SKE, ECP + SIGNED, ARIA), record(SKE, ECP + SIGNED, CAMELLIA_GCM),
            record(SKE, vec(b'') + vec(b'\x02') + vec(Y) + SIGNED, DHE_RSA),
            record(SKE, vec(b'p' * 4) + vec(b'\x02') + vec(Y) + SIGNED, DHE_RSA),
            record(SKE, vec(P) + vec(b'\x00\x01') + vec(Y) + SIGNED, DHE_RSA),
            record(SKE, vec(P) + vec(b'') + vec(Y) + SIGNED, DHE_RSA),
            record(SKE, vec(P) + vec(b'\x02') + vec(b'') + SIGNED, DHE_RSA),
            record(SKE, b'\x03\x00\x17' + vec(b'', 1) + SIGNED, ECDHE_RSA),
            record(SKE, b'\x03\x00\x17' + vec(b'\x04' + b'P' * 64, 1) + SIGNED, ECDHE_RSA),
            record(SKE, DHP + vec(SIG), SSL_DHE_RSA, version=SSL30),
            record(SKE, DHP + b'\x00\x80' + bytes(range(128)), SSL_DHE_RSA, version=SSL30),
            record(CKE, vec(POINT, 1), ECDHE_RSA), record(CKE, vec(Y), DHE_RSA), record(CKE, vec(EPMS), RSA),
            record(CKE, vec(POINT, 1), ARIA), record(CKE, vec(b'id'), PSK), record(CKE, vec(b''), DHE_RSA),
        ]
        for wire in wires:
            message = ScapyTLS(wire).msg[-1]
            octets = isinstance(message, Raw) or isinstance(getattr(message, 'params', None), Raw) \
                or isinstance(getattr(message, 'exchkeys', None), Raw)
            with self.subTest(wire=wire.hex()), mimic('scapy'):
                self.assertEqual(isinstance(TLS(wire, len(wire)).info.content[-1].body, bytes), octets)


if __name__ == '__main__':
    unittest.main()
