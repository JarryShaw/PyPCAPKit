# -*- coding: utf-8 -*-
"""#3820: under ``wireshark``, a ``CompressedCertificate`` reads as tshark 5.0.1 reads it.

``ssl_dissect_hnd_compress_certificate`` (``epan/dissectors/packet-tls-utils.c``) reads each
field, then flags an ``uncompressed_length`` of 0 "Invalid uncompressed length" and decompresses
nothing, whatever the algorithm and the message, and the record's next message is read on. RFC
8879, section 4, allows the value, so it warns on a parse, a rebuild and a construction, and is
built (#3354); unset, it is silent. tshark also flags a certificate decompressing to fewer octets
than a nonzero ``uncompressed_length``, which pcapkit does not follow, as it keeps the
certificate compressed. Every case builds its octets in memory.

"""
from __future__ import annotations

import unittest
import zlib
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.application._tls import handshake, server_hello, vec

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python record checks under a process variable.
__tier__ = 'LATEST'

#: The ``CompressedCertificate`` and ``Finished`` codes (RFC 8879 section 4, RFC 9846 section 4).
CCERT, FIN = 25, 20
#: A TLS 1.3 ``Certificate`` of one DER entry, and its zlib stream.
CERTIFICATE = vec(b'', 1) + vec(vec(b'\x30\x03\x02\x01\x01', 3) + vec(b''), 3)
ZLIB = zlib.compress(CERTIFICATE)
#: The warning an ``uncompressed_length`` of 0 raises.
PATTERN = r': invalid compressed_certificate\.uncompressed_length: 0$'


def record(*messages: bytes) -> bytes:
    """A TLS record of a ``ServerHello`` selecting TLS 1.3, then ``messages``."""
    return b'\x16\x03\x03' + vec(handshake(2, server_hello(0x1301, selected=0x0304)) + b''.join(messages))


def compressed(algorithm: int, length: int, message: bytes) -> bytes:
    """A ``CompressedCertificate`` of ``algorithm`` and ``uncompressed_length`` ``length``."""
    return handshake(CCERT, algorithm.to_bytes(2, 'big') + length.to_bytes(3, 'big') + vec(message, 3))


def unassigned() -> int:
    """The lowest algorithm the registry leaves unassigned, read from it, as a refresh may assign one."""
    from pcapkit.const.tls.certificate_compression_algorithm import CertificateCompressionAlgorithm

    return next(code for code in range(1 << 16)
                if CertificateCompressionAlgorithm.get(code).name == 'Unassigned')


class TestUncompressedLength(unittest.TestCase):

    def read(self, wire: bytes, warned: bool) -> 'Any':
        """Parse, rebuild and construct ``wire`` exactly, each warning of a length of 0 if ``warned``,
        and return its messages."""
        from pcapkit.protocols.application.tls.protocol import TLS

        with collect_protocol_warnings() as parsed:
            info = TLS(wire, len(wire)).info
        with collect_protocol_warnings() as rebuilt:
            self.assertEqual(TLS.from_data(info).data, wire)
        with collect_protocol_warnings() as built:
            fields = {key: info[key] for key in ('content_type', 'version', 'content')}
            self.assertEqual(TLS.from_fields(**fields).data, wire)
        for messages in (parsed, rebuilt, built):
            self.assertEqual(len(messages), 1 if warned else 0, messages)
            for message in messages:
                self.assertRegex(message, PATTERN)
        return info.content

    def test_0_warns_under_wireshark_whatever_the_algorithm_and_message(self) -> None:
        for label, algorithm, message in (('zlib', 1, b'zz'), ('zlib stream', 1, ZLIB), ('brotli', 2, b'zz'),
                                          ('zstd', 3, b'zz'), ('unassigned', unassigned(), b'zz')):
            for engine in (None, 'wireshark'):
                with self.subTest(label, engine=engine), mimic(engine):
                    content = self.read(record(compressed(algorithm, 0, message)), engine == 'wireshark')
                    self.assertEqual(content[-1].body.compressed_certificate_message, message)

    def test_the_next_message_reads_on(self) -> None:
        with mimic('wireshark'):
            content = self.read(record(compressed(1, 0, b'zz'), handshake(FIN, b'\xaa' * 32)), True)
        self.assertEqual([type(message.body).__name__ for message in content],
                         ['ServerHello', 'CompressedCertificate', 'Finished'])

    def test_a_length_its_certificate_falls_short_of_is_silent(self) -> None:
        for engine in (None, 'wireshark'):
            with self.subTest(engine=engine), mimic(engine):
                self.read(record(compressed(1, 100, ZLIB)), False)


if __name__ == '__main__':
    unittest.main()
