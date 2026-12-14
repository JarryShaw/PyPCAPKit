# -*- coding: utf-8 -*-
"""A ``TLSContext`` carries the cipher suite a ``ServerHello`` selects to the ``ServerKeyExchange`` and
``ClientKeyExchange`` of the later records of its connection, in either direction (#3679).

The client sends a ``ClientKeyExchange`` and the server the ``ServerHello`` (RFC 5246, section 7.3), so no
record carries both, and #3653 reads the message by a ``ServerHello`` in its own record alone. OpenSSL 3.0
reads both messages by the suite its connection holds: the client's ``set_client_ciphersuite`` (in
``tls_process_server_hello``) and the server's inline assignment (in ``tls_early_post_process_client_hello``
and ``tls_post_process_client_hello``) set ``s->s3.tmp.new_cipher``, which ``tls_process_key_exchange`` and
``tls_process_client_key_exchange`` read (``ssl/statem/statem_clnt.c``, ``ssl/statem/statem_srvr.c``). TCP
and UDP hand TLS no endpoints, so a context stands for one connection, and a parse given none keeps the
octets. Every case builds its octets in memory.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, collect_protocol_warnings
from tests.protocols.application._tls import HRR_RANDOM, ext, record, server_hello, vec

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): pure-Python record checks over in-memory frames.
__tier__ = 'LATEST'

#: Legacy versions of TLS 1.2 and DTLS 1.2, and the ``supported_versions`` value of TLS 1.3.
TLS12, DTLS12, TLS13 = 0x0303, 0xFEFD, 0x0304
#: Handshake message codes (RFC 5246, section 7.4).
SH, SKE, CKE = 2, 12, 16
#: Cipher suites of each key exchange (the TLS Cipher Suites registry), and TLS 1.3's AES-128 GCM one.
RSA, DHE_RSA, ECDHE_RSA, PSK, TLS13_SUITE = 0x009C, 0x009E, 0xC02F, 0x00A8, 0x1301
#: The generator of ``secp256r1`` (SEC 2, section 2.4.2), uncompressed, a ``dh_Yc`` and an encrypted
#: pre-master secret.
POINT = bytes.fromhex(
    '046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296'
    '4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5')
Y = b'\x05' * 8
EPMS = b'e' * 16
#: A ``ServerECDHParams`` of ``secp256r1`` signed with ``rsa_pkcs1_sha256``.
SIG = b's' * 8
ECP_SIGNED = b'\x03\x00\x17' + vec(POINT, 1) + b'\x04\x01' + vec(SIG)
#: The client's and the server's IPv4 addresses.
CLIENT, SERVER = '192.0.2.1', '192.0.2.2'


def cke(identity: 'Optional[bytes]' = None, secret: 'Optional[bytes]' = None, dh_yc: 'Optional[bytes]' = None,
        ecdh_yc: 'Optional[bytes]' = None) -> 'Any':
    """A decoded ``ClientKeyExchange``."""
    from pcapkit.protocols.application.ssl.data import ClientKeyExchange

    return ClientKeyExchange(psk_identity=identity, pre_master_secret=secret, dh_yc=dh_yc, ecdh_yc=ecdh_yc)


#: Each key exchange's ``ClientKeyExchange``, as its octets and as :func:`cke` keywords (RFC 5246, section
#: 7.4.7, RFC 8422, section 5.7, RFC 4279, section 2).
EXCHANGES = (
    ('rsa', RSA, vec(EPMS), {'secret': EPMS}),
    ('dhe_rsa', DHE_RSA, vec(Y), {'dh_yc': Y}),
    ('ecdhe_rsa', ECDHE_RSA, vec(POINT, 1), {'ecdh_yc': POINT}),
    ('psk', PSK, vec(b'id'), {'identity': b'id'}),
)


def packet(payload: bytes, *, from_server: bool, dtls: bool = False) -> bytes:
    """An IPv4 packet between :data:`CLIENT` and :data:`SERVER`, carrying ``payload`` over TCP port 443,
    or for DTLS over UDP port 5684."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.transport.tcp.protocol import TCP
    from pcapkit.protocols.transport.udp.protocol import UDP

    port = 5684 if dtls else 443
    ports = {'srcport': port, 'dstport': 50000} if from_server else {'srcport': 50000, 'dstport': port}
    transport = (UDP if dtls else TCP).from_fields(payload=payload, **ports)
    src, dst = (SERVER, CLIENT) if from_server else (CLIENT, SERVER)
    return IPv4.from_fields(src=src, dst=dst, protocol=17 if dtls else 6, payload=transport).data


def flight(suite: int, *, dtls: bool = False, after: bytes = b'') -> bytes:
    """A packet from the server whose first record is a ``ServerHello`` selecting ``suite``, then ``after``."""
    version = DTLS12 if dtls else TLS12
    return packet(record(SH, server_hello(suite, legacy=version), version=version, dtls=dtls) + after,
                  from_server=True, dtls=dtls)


def layer(wire: bytes, context: 'Any', *, dtls: bool = False) -> 'Any':
    """The first TLS or DTLS layer of the IPv4 packet ``wire``, parsed silently with ``context``."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4

    with collect_protocol_warnings() as messages:
        parsed = IPv4(wire, context=context)
    if messages:
        raise AssertionError(messages)
    proto = parsed.payload.payload
    if type(proto).__name__ != ('DTLS' if dtls else 'TLS'):
        raise AssertionError(parsed.protochain)
    return proto


def body(proto: 'Any') -> 'Any':
    """The body of the last handshake message of the record ``proto``."""
    return proto.info.content[-1].body


class AcrossRecordsTests(unittest.TestCase):
    """A message decodes by the suite a ``ServerHello`` in an earlier record of either direction selects."""

    def test_a_client_key_exchange_decodes_after_the_server_hello(self) -> None:
        """The issue's case: the client's message, in its own packet, after the server's hello."""
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        for label, suite, octets, decoded in EXCHANGES:
            for dtls in (False, True):
                with self.subTest(label, dtls=dtls):
                    version = DTLS12 if dtls else TLS12
                    wire = packet(record(CKE, octets, version=version, dtls=dtls), from_server=False, dtls=dtls)
                    context = TLSContext()
                    layer(flight(suite, dtls=dtls), context, dtls=dtls)
                    self.assertEqual(context.cipher_suite, suite)
                    self.assertEqual(body(layer(wire, context, dtls=dtls)), cke(**decoded))
                    self.assertEqual(body(layer(wire, None, dtls=dtls)), octets)

    def test_a_server_key_exchange_decodes_in_a_later_packet(self) -> None:
        from pcapkit.protocols.application.ssl.data import ServerKeyExchange
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        context = TLSContext()
        layer(flight(ECDHE_RSA), context)
        message = body(layer(packet(record(SKE, ECP_SIGNED), from_server=True), context))
        self.assertIsInstance(message, ServerKeyExchange)
        self.assertEqual((message.params.public, message.algorithm, message.signature), (POINT, 0x0401, SIG))

    def test_a_record_after_the_hello_in_its_segment_reads_the_suite(self) -> None:
        """#3653 leaves it its octets with no context."""
        from pcapkit.protocols.application.ssl.data import ServerKeyExchange
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        wire = flight(ECDHE_RSA, after=record(SKE, ECP_SIGNED))
        self.assertIsInstance(body(layer(wire, TLSContext()).payload), ServerKeyExchange)
        self.assertEqual(body(layer(wire, None).payload), ECP_SIGNED)

    def test_an_extraction_carries_the_suite_across_its_frames(self) -> None:
        import pcapkit
        from pcapkit.protocols.application.ssl.protocol import TLSContext
        from pcapkit.utilities.warnings import ExtractionWarning

        frames = (flight(ECDHE_RSA), packet(record(CKE, vec(POINT, 1)), from_server=False))
        capture = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
        for index, wire in enumerate(frames):
            frame = bytes(12) + b'\x08\x00' + wire
            capture += struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame
        for context, expected in ((TLSContext(), cke(ecdh_yc=POINT)), (None, vec(POINT, 1))):
            with self.subTest(context=context):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', ExtractionWarning)  # the end of the capture
                    extraction = pcapkit.extract(fin=io.BytesIO(capture), context=context)
                self.addCleanup(close_extractor, extraction)
                self.assertEqual(body(extraction.frame[1]['TLS']), expected)


class NegotiationTests(unittest.TestCase):
    """Which ``ServerHello`` sets the suite, and which suite a message reads."""

    def test_a_server_hello_in_the_record_comes_first(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        context = TLSContext(RSA)
        wire = packet(record(CKE, vec(POINT, 1), ECDHE_RSA), from_server=False)
        self.assertEqual(body(layer(wire, context)), cke(ecdh_yc=POINT))
        self.assertEqual(context.cipher_suite, ECDHE_RSA)

    def test_a_later_server_hello_replaces_the_suite(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        context = TLSContext()
        layer(flight(ECDHE_RSA), context)
        layer(flight(RSA), context)
        self.assertEqual(context.cipher_suite, RSA)
        self.assertEqual(body(layer(packet(record(CKE, vec(EPMS)), from_server=False), context)), cke(secret=EPMS))

    def test_a_hello_retry_request_sets_none(self) -> None:
        """As it sets none for the messages after it in its record (#3653)."""
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        hrr = record(SH, server_hello(TLS13_SUITE, selected=TLS13, random=HRR_RANDOM))
        for suite in (None, ECDHE_RSA):
            with self.subTest(suite=suite):
                context = TLSContext(suite)
                layer(packet(hrr, from_server=True), context)
                self.assertEqual(context.cipher_suite, suite)

    def test_a_tls_1_3_server_hello_leaves_no_key_exchange(self) -> None:
        """TLS 1.3 reserves both messages (RFC 9846, appendix B.3)."""
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        context = TLSContext(ECDHE_RSA)
        layer(packet(record(SH, server_hello(TLS13_SUITE, selected=TLS13)), from_server=True), context)
        self.assertEqual(context.cipher_suite, TLS13_SUITE)
        self.assertEqual(body(layer(packet(record(CKE, vec(POINT, 1)), from_server=False), context)), vec(POINT, 1))

    def test_a_suite_known_out_of_band(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        for label, suite, octets, decoded in EXCHANGES:
            with self.subTest(label):
                wire = packet(record(CKE, octets), from_server=False)
                self.assertEqual(body(layer(wire, TLSContext(suite))), cke(**decoded))

    def test_a_dtls_context_beside_it_still_learns_its_ids(self) -> None:
        """A DTLS record looks the suite up as ``TLS``, leaving ``DTLS`` to the connection IDs."""
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.application.dtls.protocol import DTLSContext
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        wire = packet(record(CKE, vec(POINT, 1), version=DTLS12, dtls=True), from_server=False, dtls=True)
        for registry in (ContextRegistry(TLSContext(ECDHE_RSA)), ContextRegistry(DTLSContext(), TLSContext(ECDHE_RSA))):
            with self.subTest(names=tuple(registry)):
                self.assertEqual(body(layer(wire, registry, dtls=True)), cke(ecdh_yc=POINT))
        cid = b'\x01\x02'
        hello = server_hello(ECDHE_RSA, legacy=DTLS12)[:-2] + vec(ext(54, vec(cid, 1)))  # connection_id
        registry = ContextRegistry(TLSContext())
        layer(packet(record(SH, hello, version=DTLS12, dtls=True), from_server=True, dtls=True), registry, dtls=True)
        self.assertEqual(registry.match(['TLS'], TLSContext).cipher_suite, ECDHE_RSA)  # type: ignore[union-attr]
        self.assertEqual(registry.match(['DTLS'], DTLSContext).connection_ids, (cid,))  # type: ignore[union-attr]


class RoundTripTests(unittest.TestCase):
    """A record read by a context rebuilds and constructs to its octets, given the context again."""

    def test_each_record_round_trips(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.protocol import TLSContext
        from pcapkit.protocols.application.tls.protocol import TLS

        for label, suite, octets, decoded in EXCHANGES:
            for dtls in (False, True):
                with self.subTest(label, dtls=dtls):
                    proto = DTLS if dtls else TLS
                    version = DTLS12 if dtls else TLS12
                    wire = record(CKE, octets, version=version, dtls=dtls)
                    keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
                    with collect_protocol_warnings() as messages:
                        parsed = proto(wire, len(wire), context=TLSContext(suite))
                        rebuilt = proto.from_data(parsed.info, context=TLSContext(suite))
                        made = proto.from_fields(context=TLSContext(suite),
                                                 **{key: parsed.info[key] for key in keys if key in parsed.info})
                    self.assertEqual(messages, [])
                    for each in (parsed, rebuilt, made):
                        self.assertEqual(each.data, wire)
                        self.assertEqual(body(each), cke(**decoded))
                    self.assertEqual(body(proto.from_data(parsed.info)), octets)


class ContextTests(unittest.TestCase):
    """The context itself."""

    def test_its_suite(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import TLSContext

        self.assertEqual(TLSContext.protocol(), ('TLS',))
        self.assertIsNone(TLSContext().cipher_suite)
        for suite in (0, ECDHE_RSA, 0xFFFF):
            with self.subTest(suite=suite):
                self.assertEqual(TLSContext(suite).cipher_suite, suite)
                self.assertEqual(TLSContext(cipher_suite=suite).cipher_suite, suite)
        context = TLSContext(RSA)
        context.negotiate(PSK)
        self.assertEqual(context.cipher_suite, PSK)

    def test_an_invalid_suite_is_refused(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import TLSContext
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (True, -1, 0x10000, '1', 1.0, b'\x00\x9c'):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ProtocolError, r'^TLS: invalid cipher suite: '):
                    TLSContext(value)  # type: ignore[arg-type]
                context = TLSContext(RSA)
                with self.assertRaisesRegex(ProtocolError, r'^TLS: invalid cipher suite: '):
                    context.negotiate(value)  # type: ignore[arg-type]
                self.assertEqual(context.cipher_suite, RSA)


if __name__ == '__main__':
    unittest.main()
