# -*- coding: utf-8 -*-
"""GitHub issue #3675: an SSL 3.0 ``CertificateVerify``'s ``signature`` has a 2-octet length, unset
and under every engine.

RFC 6101, section 5.6.8, gives SSL 3.0's ``digitally-signed`` element no encoding. OpenSSL 1.0.2's
``ssl3_get_cert_verify`` (``ssl/s3_srvr.c``) reads the length, as Wireshark's
``ssl_dissect_digitally_signed`` (``epan/dissectors/packet-tls-utils.c``) does in every version and
Scapy 2.8.0's ``SigLenField`` from SSL 3.0 on; dpkt 1.9.8 keeps the body as ``TLSUnknownHandshake``
octets, so ``dpkt`` is as unset. So SSL 3.0 reads and builds the structure TLS 1.0 does, and a body
the length does not tile stays its octets. Every case builds its octets in memory.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.application._tls import handshake, vec

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python record checks under a process variable.
__tier__ = 'LATEST'

#: The ``handshake`` content type and the ``certificate_verify`` message type (RFC 6101, sections
#: 5.2.1 and 5.6).
HANDSHAKE, CV = 22, 15
#: The record versions of SSL 3.0 and TLS 1.0.
SSL30, TLS10 = 0x0300, 0x0301
#: The issue's signature, which OpenSSL writes behind ``00 80``.
SIGNATURE = bytes(range(128))


def record(body: bytes, version: int = SSL30) -> bytes:
    """A ``handshake`` record of ``version`` carrying one ``CertificateVerify`` of ``body``."""
    return bytes([HANDSHAKE]) + version.to_bytes(2, 'big') + vec(handshake(CV, body))


class SignatureLengthTests(unittest.TestCase):
    """An SSL 3.0 ``signature`` is read and built behind its length."""

    def round_trip(self, wire: bytes) -> 'Any':
        """Parse ``wire`` silently, rebuild and construct it exactly, and return its message's body."""
        from pcapkit.protocols.application.tls.protocol import TLS

        with collect_protocol_warnings() as messages:
            parsed = TLS(wire, len(wire))
            self.assertEqual(parsed.data, wire)
            self.assertEqual(TLS.from_data(parsed.info).data, wire)
            info = parsed.info
            built = TLS.from_fields(content_type=info.content_type, version=info.version, content=info.content)
            self.assertEqual(built.data, wire)
        self.assertEqual(messages, [])
        message, = info.content
        return message.body

    def test_the_issues_signature_reads_as_its_128_octets(self) -> None:
        from pcapkit.protocols.application.ssl.data import CertificateVerify

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                body = self.round_trip(record(b'\x00\x80' + SIGNATURE))
                self.assertIsInstance(body, CertificateVerify)
                self.assertIsNone(body.algorithm)
                self.assertEqual(len(body.signature), 128)
                self.assertEqual(body.signature, SIGNATURE)

    def test_a_signature_reads_as_tls_1_0_reads_it(self) -> None:
        for value in VALUES:
            for signature in (b'', b'sig', SIGNATURE):
                with self.subTest(mimic=value, length=len(signature)), mimic(value):
                    ssl = self.round_trip(record(vec(signature)))
                    tls = self.round_trip(record(vec(signature), TLS10))
                    self.assertEqual((ssl.algorithm, ssl.signature), (None, signature))
                    self.assertEqual((ssl.algorithm, ssl.signature), (tls.algorithm, tls.signature))

    def test_a_construction_writes_the_length(self) -> None:
        from pcapkit.protocols.application.ssl.data import CertificateVerify, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        for value in VALUES:
            for signature in (b'', SIGNATURE):
                with self.subTest(mimic=value, length=len(signature)), mimic(value):
                    message = Handshake(msg_type=CV, length=0,
                                        body=CertificateVerify(algorithm=None, signature=signature))
                    built = TLS.from_fields(content_type=HANDSHAKE, version=SSL30, content=(message,))
                    self.assertEqual(built.data, record(vec(signature)))

    def test_a_body_its_length_does_not_tile_stays_its_octets(self) -> None:
        cases = [
            # (label, body)
            ('the signature alone', SIGNATURE),
            ('a length past the body', b'\x00\x81' + SIGNATURE),
            ('octets after the signature', b'\x00\x80' + SIGNATURE + b'\x00'),
            ('half a length', b'\x00'),
        ]
        for value in VALUES:
            for label, body in cases:
                with self.subTest(label, mimic=value), mimic(value):
                    self.assertEqual(self.round_trip(record(body)), body)


if __name__ == '__main__':
    unittest.main()
