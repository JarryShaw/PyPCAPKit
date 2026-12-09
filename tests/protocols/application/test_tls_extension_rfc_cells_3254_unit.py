# -*- coding: utf-8 -*-
"""``status_request``, ``signed_certificate_timestamp``, ``compress_certificate`` and
``early_data`` decode, and build, in the ``Certificate``, ``CertificateRequest`` and
``NewSessionTicket`` cells their RFCs define (#3254).

- ``status_request``: a ``CertificateStatus`` (RFC 6066 section 8) in a ``Certificate``, and
  empty in a ``CertificateRequest`` (RFC 9846 section 4.5.1.1).
- ``signed_certificate_timestamp``: the IANA registry's TLS 1.3 column lists CH, CR and CT. A
  ``Certificate`` carries the ``SignedCertificateTimestampList`` (RFC 9846 section 4.5.1.1), and a
  ``CertificateRequest`` the request, empty as in a ``ClientHello`` (RFC 6962 section 3.3.1).
- ``compress_certificate``: a ``CertificateCompressionAlgorithms`` in a ``CertificateRequest``
  too (RFC 8879 section 3).
- ``early_data``: a ``uint32 max_early_data_size`` in a ``NewSessionTicket`` (RFC 9846
  section 4.3.10).

With ``PCAPKIT_MIMIC=wireshark``, Wireshark's ``ssl_dissect_hnd_extension``
(``epan/dissectors/packet-tls-utils.c`` at ``0235e7b9e67b23c2e5a27f826b9ad00069415d81``) reads
the same structures there, but for ``status_request`` in a DTLS ``Certificate``: its
``tls_dissect_hnd_certificate_status`` runs under ``is_tls13``, which compares the session's
version with TLS 1.3's alone, so a DTLS 1.3 one reads nothing.

These messages' bodies stay undecoded in a record (#2437), so the cases call the extension-list
reader and constructor with the message, as ``test_tls_extension_wireshark_gating_3228_unit.py``
does.

"""
from __future__ import annotations

import contextlib
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.utilities._harness import capture

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Handshake message codes (RFC 9846 section 4).
NST, CT, CR = 4, 11, 13
#: A DER-encoded OCSP response's octets: an empty SEQUENCE, as far as the framing cares.
DER = b'\x30\x00'
#: ``CertificateStatus``: ``ocsp`` (1), then ``opaque OCSPResponse<1..2^24-1>``, a 3-octet length.
STATUS = b'\x01' + b'\x00\x00\x02' + DER
#: A ``SignedCertificateTimestampList`` of one two-octet ``SerializedSCT``.
SCTS = b'\x00\x04' + b'\x00\x02' + b'\xab\xcd'
#: A ``CertificateCompressionAlgorithms`` of brotli (2) and zlib (1).
ALGORITHMS = b'\x04' + b'\x00\x02\x00\x01'
#: ``max_early_data_size`` of 16384, a ``uint32``.
MAX_EARLY = b'\x00\x00\x40\x00'


def _ext(code: int, data: bytes) -> bytes:
    return code.to_bytes(2, 'big') + len(data).to_bytes(2, 'big') + data


def _vec(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, 'big') + data


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def _proto(*, dtls: bool) -> 'Any':
    """A parsed TLS or DTLS layer, whose extension helpers the tests call."""
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    if dtls:
        body = b'\xfe\xfd' + bytes(range(32, 64)) + b'\x00' + b'\x13\x01' + b'\x00' + _vec(b'')
        message = b'\x02' + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body
        wire = b'\x16\xfe\xfd' + bytes(2) + (1).to_bytes(6, 'big') + _vec(message)
        return DTLS(wire, len(wire))
    fragment = b'\x08' + (2).to_bytes(3, 'big') + _vec(b'')
    wire = b'\x16\x03\x03' + len(fragment).to_bytes(2, 'big') + fragment
    return TLS(wire, len(wire))


def cells() -> 'list[tuple[str, int, int, bytes, Any, dict[str, Any]]]':
    """Each cell: its name, extension type, message, body, decoded model, and the keyword
    arguments that build it."""
    from pcapkit.const.tls.certificate_compression_algorithm import CertificateCompressionAlgorithm
    from pcapkit.const.tls.certificate_status_type import CertificateStatusType
    from pcapkit.protocols.application.ssl import data as D

    return [
        ('status_request in a Certificate', 5, CT, STATUS,
         D.CertificateStatus(status_type=CertificateStatusType.ocsp, response=DER), {'response': DER}),
        ('status_request in a CertificateRequest', 5, CR, b'', D.Empty(), {}),
        ('signed_certificate_timestamp in a Certificate', 18, CT, SCTS,
         D.SignedCertificateTimestampList(sct_list=(b'\xab\xcd',)), {'sct_list': (b'\xab\xcd',)}),
        ('signed_certificate_timestamp in a CertificateRequest', 18, CR, b'', D.Empty(), {}),
        ('compress_certificate in a CertificateRequest', 27, CR, ALGORITHMS,
         D.CertificateCompressionAlgorithms(algorithms=(CertificateCompressionAlgorithm.brotli,
                                                        CertificateCompressionAlgorithm.zlib)),
         {'algorithms': (CertificateCompressionAlgorithm.brotli, 1)}),
        ('early_data in a NewSessionTicket', 42, NST, MAX_EARLY,
         D.EarlyDataNewSessionTicket(max_early_data_size=0x4000), {'max_early_data_size': 0x4000}),
    ]


class RfcCellTests(unittest.TestCase):
    """Each cell reads its RFC's structure and round-trips exactly, unset and under ``wireshark``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def _cases() -> 'list[tuple[Optional[str], bool, tuple[str, int, int, bytes, Any, dict[str, Any]]]]':
        """Each cell under each value and record layer; WiresharkDtlsTests covers the one that differs."""
        return [(value, dtls, cell) for value in (None, 'wireshark') for dtls in (False, True) for cell in cells()
                if not (value == 'wireshark' and dtls and cell[1:3] == (5, CT))]

    def test_each_cell_decodes_its_structure(self) -> None:
        for value, dtls, (name, code, msg_type, body, model, _) in self._cases():
            with self.subTest(mimic=value, dtls=dtls, cell=name), mimic(value):
                ext, = _proto(dtls=dtls)._read_tls_extensions(_ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual((int(ext.type), ext.data), (code, model))

    def test_parse_then_rebuild_is_byte_exact(self) -> None:
        for value, dtls, (name, code, msg_type, body, _, _) in self._cases():
            with self.subTest(mimic=value, dtls=dtls, cell=name), mimic(value):
                proto = _proto(dtls=dtls)
                ext, = proto._read_tls_extensions(_ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), _ext(code, body).hex())

    def test_make_then_parse_is_byte_exact(self) -> None:
        for value, dtls, (name, code, msg_type, body, model, kwargs) in self._cases():
            with self.subTest(mimic=value, dtls=dtls, cell=name), mimic(value):
                proto = _proto(dtls=dtls)
                made = proto._make_tls_extensions([(code, kwargs)], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), _ext(code, body).hex())
                ext, = proto._read_tls_extensions(made, msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(ext.data, model)

    def test_the_status_type_is_the_rfc_6066_code(self) -> None:
        """The decoded status is ``ocsp``, its response the 3-octet-length vector's contents."""
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType

        ext, = _proto(dtls=False)._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
        self.assertIs(ext.data.status_type, CertificateStatusType.ocsp)
        self.assertEqual(ext.data.response, STATUS[4:])
        self.assertEqual(int.from_bytes(STATUS[1:4], 'big'), len(ext.data.response))

    def test_a_body_the_structure_does_not_take_stays_raw_and_quiet(self) -> None:
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        for name, code, msg_type, body in (
                ('an OCSPResponse past the body', 5, CT, b'\x01' + b'\x00\x00\x09' + DER),
                ('octets after the OCSPResponse', 5, CT, STATUS + b'\x00'),
                ('a status type alone', 5, CT, b'\x01'),
                ('an odd algorithm list', 27, CR, b'\x03\x00\x02\x00'),
        ):
            for value in (None, 'wireshark'):
                with self.subTest(case=name, mimic=value), mimic(value), capture(logger) as logs:
                    ext, = proto._read_tls_extensions(_ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, body)
                    made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(code, body).hex())
                    self.assertEqual(logs.messages, [])

    def test_a_body_held_where_the_rfc_defines_it_empty_stays_raw_and_warns(self) -> None:
        """A ``CertificateRequest``'s ``status_request`` and ``signed_certificate_timestamp`` are empty,
        so octets there warn, under ``wireshark`` too (#3395)."""
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        for name, code, body in (('a status_request request', 5, b'\x01' + _vec(b'') + _vec(b'')),
                                 ('an SCT list', 18, SCTS)):
            for value in (None, 'wireshark'):
                with self.subTest(case=name, mimic=value), mimic(value), capture(logger) as logs:
                    ext, = proto._read_tls_extensions(_ext(code, body), msg_type=CR)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, body)
                    made = proto._make_tls_extensions([ext], msg_type=CR)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(code, body).hex())
                    self.assertEqual(logs.messages, [
                        ('WARNING', f'{proto.alias}: [Extension {code}] invalid extension_data: not empty')])

    def test_a_5_octet_max_early_data_size_stays_raw_and_warns(self) -> None:
        """An octet after the structure's one field warns, under ``wireshark`` too, as one shorter
        than it does (#3509, #3526)."""
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        body = MAX_EARLY + b'\x00'
        for value in (None, 'wireshark'):
            with self.subTest(mimic=value), mimic(value), capture(logger) as logs:
                ext, = proto._read_tls_extensions(_ext(42, body), msg_type=NST)  # pylint: disable=protected-access
                self.assertEqual(ext.data, body)
                made = proto._make_tls_extensions([ext], msg_type=NST)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), _ext(42, body).hex())
                self.assertEqual(logs.messages, [
                    ('WARNING', f'{proto.alias}: [Extension 42] invalid extension_data: 1 octet after '
                                'max_early_data_size')])

    def test_dpkt_reads_as_unset(self) -> None:
        """``scapy`` reads these cells as Scapy does, which
        ``test_tls_extension_scapy_gating_3264_unit.py`` checks (#3264)."""
        proto = _proto(dtls=False)
        for name, code, msg_type, body, model, kwargs in cells():
            with self.subTest(cell=name), mimic('dpkt'):
                ext, = proto._read_tls_extensions(_ext(code, body), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(ext.data, model)
                made = proto._make_tls_extensions([(code, kwargs)], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), _ext(code, body).hex())


class WiresharkDtlsTests(unittest.TestCase):
    """``status_request`` in a DTLS ``Certificate``: unset it is a ``CertificateStatus``, and Wireshark
    reads nothing of it, as ``is_tls13`` fails for a DTLS 1.3 session."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_wireshark_keeps_the_status_raw_and_reads_an_empty_body(self) -> None:
        from pcapkit.protocols.application.ssl.data import CertificateStatus, Empty
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        proto = _proto(dtls=True)
        with mimic('wireshark'):
            ext, = proto._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
            self.assertEqual(ext.data, STATUS)
            ext, = proto._read_tls_extensions(_ext(5, b''), msg_type=CT)  # pylint: disable=protected-access
            self.assertEqual(ext.data, Empty())
            self.assertEqual(proto._make_tls_extensions([ext], msg_type=CT).hex(), '00050000')  # pylint: disable=protected-access
            self.assertEqual(proto._make_tls_extensions([(5, {'response': DER})], msg_type=CT).hex(),  # pylint: disable=protected-access
                             '00050000')
            # NOTE: a decoded body decides the structure itself, as for every gated pair.
            status = proto._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
            self.assertEqual(proto._make_tls_extensions(status, msg_type=CT), _ext(5, STATUS))  # pylint: disable=protected-access
        ext, = proto._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
        self.assertIsInstance(ext.data, CertificateStatus)
        # NOTE: an empty one is too short for its status_type (#3509).
        with self.assertWarnsRegex(ProtocolWarning, r'\[Extension 5\] invalid status_type: shorter than 1 octet$'):
            ext, = proto._read_tls_extensions(_ext(5, b''), msg_type=CT)  # pylint: disable=protected-access
        self.assertEqual(ext.data, b'')
        with self.assertRaises(ProtocolError):
            proto._make_tls_extensions([(5, {})], msg_type=CT)  # pylint: disable=protected-access

    def test_tls_reads_the_status_under_wireshark(self) -> None:
        from pcapkit.protocols.application.ssl.data import CertificateStatus

        with mimic('wireshark'):
            ext, = _proto(dtls=False)._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
        self.assertIsInstance(ext.data, CertificateStatus)


class MakeTests(unittest.TestCase):
    """The constructors take a member or an :class:`int`, and refuse what has no structure."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_status_type_takes_a_member_or_an_int(self) -> None:
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto(dtls=False)
        for status_type in (CertificateStatusType.ocsp, 1):
            with self.subTest(status_type=status_type):
                made = proto._make_tls_extensions(  # pylint: disable=protected-access
                    [(5, {'status_type': status_type, 'response': DER})], msg_type=CT)
                self.assertEqual(made.hex(), _ext(5, STATUS).hex())
        with self.assertRaises(ProtocolError):
            proto._make_tls_extensions([(5, {'status_type': 'ocsp', 'response': DER})], msg_type=CT)  # pylint: disable=protected-access

    def test_a_missing_or_undefined_value_is_refused(self) -> None:
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType
        from pcapkit.protocols.application.ssl.data import CertificateStatus, Cookie, Extension
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto(dtls=False)
        for name, extension, msg_type in (
                ('no response', (5, {}), CT),
                ('a status type with no response structure', (5, {'status_type': 2, 'response': DER}), CT),
                ('decoded ocsp_multi', Extension(type=5, data=CertificateStatus(
                    status_type=CertificateStatusType.ocsp_multi_RESERVED, response=DER)), CT),
                ('no max_early_data_size', (42, {}), NST),
                ('early_data of another structure', Extension(type=42, data=Cookie(cookie=b'x')), NST),
        ):
            with self.subTest(case=name), self.assertRaises(ProtocolError):
                proto._make_tls_extensions([extension], msg_type=msg_type)  # pylint: disable=protected-access

    def test_max_early_data_size_fits_a_uint32(self) -> None:
        from pcapkit.utilities.exceptions import StructError

        proto = _proto(dtls=False)
        made = proto._make_tls_extensions([(42, {'max_early_data_size': 0xFFFFFFFF})], msg_type=NST)  # pylint: disable=protected-access
        self.assertEqual(made.hex(), _ext(42, b'\xff' * 4).hex())
        with self.assertRaises(StructError):
            proto._make_tls_extensions([(42, {'max_early_data_size': 1 << 32})], msg_type=NST)  # pylint: disable=protected-access

    def test_the_other_early_data_messages_stay_empty(self) -> None:
        """A ``ClientHello``'s and ``EncryptedExtensions``' ``early_data`` builds empty, size or not."""
        proto = _proto(dtls=False)
        for msg_type in (1, 8):
            with self.subTest(message=msg_type):
                made = proto._make_tls_extensions([(42, {'max_early_data_size': 7})], msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), '002a0000')


if __name__ == '__main__':
    unittest.main()
