# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=wireshark``, a ``status_request`` of ``ocsp_multi`` (RFC 6961 section 2.2,
value 2) decodes and builds as Wireshark reads it (#3274).

Wireshark's ``epan/dissectors/packet-tls-utils.c`` at ``2e7c8f50c4800bae4880d781ebad5a8cb60f9185``
reads it from the ``SSL_HND_HELLO_EXT_STATUS_REQUEST`` case of ``ssl_dissect_hnd_extension``:

- in a ``ClientHello``, ``ssl_dissect_hnd_hello_ext_status_request``, whose ``ocsp_multi`` case
  shares ``ocsp``'s ``OCSPStatusRequest``, with no ``request_length``, as ``has_length`` is false;
- in a TLS 1.3 ``Certificate``, under ``is_tls13``, ``tls_dissect_hnd_certificate_status``, whose
  ``ocsp_multi`` case reads an ``OCSPResponseList``: a 3-octet-length vector of 3-octet-length
  ``OCSPResponse`` items, each of which RFC 6961 lets be empty.

Unset, and with ``dpkt`` or ``scapy``, the body stays raw: ``status_request`` defines ``ocsp`` alone
(RFC 6066 section 8), and RFC 9846, which obsoletes RFC 6961, reserves value 2 (section 11).
``dpkt.ssl.parse_extensions`` keeps every body raw, and Scapy's ``TLS_Ext_CSR`` reads ``Raw`` for any
status type but ``ocsp``.

A ``Certificate``'s body stays undecoded in a record (#2437), so its cases call the extension-list
reader and constructor with the message, as ``test_tls_extension_rfc_cells_3254_unit.py`` does.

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
CH, SH, CT = 1, 2, 11
#: A ``ResponderID``: ``byKey``, a ``[2]``-tagged OCTET STRING (RFC 6960 section 4.2.1).
RESPONDER = b'\xa2\x06\x04\x04' + b'\x01\x02\x03\x04'
#: OCSP request ``Extensions``: an empty SEQUENCE, as far as the framing cares.
EXTENSIONS = b'\x30\x00'
#: Two DER-encoded ``OCSPResponse`` values: ``unauthorized`` (6), with no ``responseBytes``.
DER, DER2 = b'\x30\x00', b'\x30\x03\x0a\x01\x06'


def _ext(code: int, data: bytes) -> bytes:
    return code.to_bytes(2, 'big') + len(data).to_bytes(2, 'big') + data


def _vec(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, 'big') + data


#: A ``ClientHello``'s request: ``ocsp_multi``, then an ``OCSPStatusRequest`` as for ``ocsp``.
REQUEST = b'\x02' + _vec(_vec(RESPONDER)) + _vec(EXTENSIONS)
#: A ``Certificate``'s status: ``ocsp_multi``, then an ``OCSPResponseList`` of three responses,
#: the second empty, as RFC 6961 section 2.2 allows for a certificate with none.
STATUS = b'\x02' + _vec(_vec(DER, 3) + _vec(b'', 3) + _vec(DER2, 3), 3)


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


def _client_hello(*extensions: bytes) -> bytes:
    """A TLS 1.2 record of a ``ClientHello`` carrying ``extensions``."""
    body = (b'\x03\x03' + bytes(range(32)) + b'\x00' + _vec(b'\x13\x01') + _vec(b'\x00', 1)
            + _vec(b''.join(extensions)))
    fragment = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x03' + len(fragment).to_bytes(2, 'big') + fragment


def models() -> 'tuple[Any, Any]':
    """The decoded :data:`REQUEST` and :data:`STATUS`."""
    from pcapkit.const.tls.certificate_status_type import CertificateStatusType
    from pcapkit.protocols.application.ssl import data as D

    multi = CertificateStatusType.ocsp_multi_RESERVED
    request = D.CertificateStatusRequest(status_type=multi, request=D.OCSPStatusRequest(
        responder_id_list=(RESPONDER,), request_extensions=EXTENSIONS))
    status = D.CertificateStatus(status_type=multi, response=D.OCSPResponseList(ocsp_response_list=(DER, b'', DER2)))
    return request, status


def cells(*, dtls: bool) -> 'list[tuple[str, int, bytes, Any, dict[str, Any]]]':
    """Each cell Wireshark reads ``ocsp_multi`` in: its name, message, body, decoded model, and the
    keyword arguments that build it."""
    request, status = models()
    out = [('a ClientHello request', CH, REQUEST, request,
            {'status_type': 2, 'responder_id_list': (RESPONDER,), 'request_extensions': EXTENSIONS})]
    if not dtls:
        out.append(('a Certificate status', CT, STATUS, status,
                    {'status_type': 2, 'ocsp_response_list': (DER, b'', DER2)}))
    return out


class WiresharkReadTests(unittest.TestCase):
    """Each cell reads Wireshark's structure, and round-trips exactly, in either record layer."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_cell_decodes_its_structure(self) -> None:
        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for name, msg_type, body, model, _ in cells(dtls=dtls):
                with self.subTest(dtls=dtls, cell=name), mimic('wireshark'):
                    ext, = proto._read_tls_extensions(_ext(5, body), msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, model)

    def test_the_fields_are_rfc_6961_s(self) -> None:
        """``ocsp_multi`` is value 2, and the list's length covers each item and its 3-octet length."""
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType

        with mimic('wireshark'):
            ext, = _proto(dtls=False)._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
        self.assertIs(ext.data.status_type, CertificateStatusType.ocsp_multi_RESERVED)
        self.assertEqual(int(ext.data.status_type), 2)
        responses = ext.data.response.ocsp_response_list
        self.assertEqual(int.from_bytes(STATUS[1:4], 'big'), sum(3 + len(item) for item in responses))
        self.assertEqual(int.from_bytes(STATUS[1:4], 'big'), len(STATUS) - 4)

    def test_parse_then_rebuild_is_byte_exact(self) -> None:
        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for name, msg_type, body, _, _ in cells(dtls=dtls):
                with self.subTest(dtls=dtls, cell=name), mimic('wireshark'):
                    ext, = proto._read_tls_extensions(_ext(5, body), msg_type=msg_type)  # pylint: disable=protected-access
                    made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(5, body).hex())

    def test_ocsp_reads_as_before(self) -> None:
        """Wireshark's structures read ``ocsp`` into the models the RFC reading gives."""
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType
        from pcapkit.protocols.application.ssl import data as D

        proto = _proto(dtls=False)
        ocsp = CertificateStatusType.ocsp
        for msg_type, body, model in (
                (CH, b'\x01' + REQUEST[1:], D.CertificateStatusRequest(status_type=ocsp, request=D.OCSPStatusRequest(
                    responder_id_list=(RESPONDER,), request_extensions=EXTENSIONS))),
                (CT, b'\x01' + _vec(DER, 3), D.CertificateStatus(status_type=ocsp, response=DER)),
        ):
            for value in (None, 'wireshark'):
                with self.subTest(message=msg_type, mimic=value), mimic(value):
                    ext, = proto._read_tls_extensions(_ext(5, body), msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, model)
                    self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type), _ext(5, body))  # pylint: disable=protected-access

    def test_a_dtls_certificate_keeps_it_raw(self) -> None:
        """``tls_dissect_hnd_certificate_status`` runs under ``is_tls13``, which a DTLS 1.3 session fails."""
        proto = _proto(dtls=True)
        with mimic('wireshark'):
            ext, = proto._read_tls_extensions(_ext(5, STATUS), msg_type=CT)  # pylint: disable=protected-access
            self.assertEqual(ext.data, STATUS)
            self.assertEqual(proto._make_tls_extensions([ext], msg_type=CT), _ext(5, STATUS))  # pylint: disable=protected-access

    def test_a_body_the_structure_does_not_take_stays_raw_and_quiet(self) -> None:
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        for name, msg_type, body in (
                ('a status type alone', CT, b'\x02'),
                ('a list past the body', CT, b'\x02' + b'\x00\x00\x09' + _vec(DER, 3)),
                ('a response past its list', CT, b'\x02' + _vec(b'\x00\x00\x05' + DER, 3)),
                ('octets after the list', CT, STATUS + b'\x00'),
                ('octets after the request', CH, REQUEST + b'\x00'),
                ('a responder list past the request', CH, b'\x02' + b'\x00\x0b' + RESPONDER + _vec(b'')),
        ):
            with self.subTest(case=name), mimic('wireshark'), capture(logger) as logs:
                ext, = proto._read_tls_extensions(_ext(5, body), msg_type=msg_type)  # pylint: disable=protected-access
                self.assertEqual(ext.data, body)
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type), _ext(5, body))  # pylint: disable=protected-access
                self.assertEqual(logs.messages, [])

    def test_a_request_in_a_server_hello_stays_raw_and_warns(self) -> None:
        """A ``ServerHello``'s ``status_request`` is empty, so a request there warns (#3395)."""
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        with mimic('wireshark'), capture(logger) as logs:
            ext, = proto._read_tls_extensions(_ext(5, REQUEST), msg_type=SH)  # pylint: disable=protected-access
            self.assertEqual(ext.data, REQUEST)
            self.assertEqual(proto._make_tls_extensions([ext], msg_type=SH), _ext(5, REQUEST))  # pylint: disable=protected-access
        self.assertEqual(logs.messages, [('WARNING', f'{proto.alias}: [Extension 5] invalid extension_data: not empty')])


class WiresharkMakeTests(unittest.TestCase):
    """Keyword arguments build each cell, taking a member or an :class:`int`, and what has no
    structure is refused."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_make_then_parse_is_byte_exact(self) -> None:
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType

        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for name, msg_type, body, model, kwargs in cells(dtls=dtls):
                for status_type in (2, CertificateStatusType.ocsp_multi_RESERVED):
                    with self.subTest(dtls=dtls, cell=name, status_type=status_type), mimic('wireshark'):
                        extension = (5, {**kwargs, 'status_type': status_type})
                        made = proto._make_tls_extensions([extension], msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(5, body).hex())
                        ext, = proto._read_tls_extensions(made, msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, model)

    def test_a_record_round_trips(self) -> None:
        """A ``ClientHello`` record: parse, ``from_data`` and ``make`` from its data or from keyword
        arguments all give its octets."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ClientHello, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = _client_hello(_ext(5, REQUEST))
        request, _ = models()
        body = ClientHello(version=0x0303, random=bytes(range(32)), session_id=b'', cookie=None,
                           cipher_suites=(0x1301,), compression_methods=(0,),
                           extensions=((5, cells(dtls=False)[0][4]),))
        content = (Handshake(msg_type=HandshakeType.client_hello, length=0, body=body),)
        with mimic('wireshark'):
            parsed = TLS(wire, len(wire))
            ext, = parsed.info.content[0].body.extensions
            self.assertEqual(ext.data, request)
            self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
            made = object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303,
                                            content=parsed.info.content)
            self.assertEqual(bytes(made).hex(), wire.hex())
            built = TLS(content_type=ContentType.handshake, version=0x0303, content=content)
            self.assertEqual(bytes(built).hex(), wire.hex())
            ext, = TLS(bytes(built), len(wire)).info.content[0].body.extensions
            self.assertEqual(ext.data, request)

    def test_what_has_no_structure_is_refused(self) -> None:
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType
        from pcapkit.protocols.application.ssl import data as D
        from pcapkit.utilities.exceptions import ProtocolError

        request, status = models()
        ocsp = CertificateStatusType.ocsp
        multi = CertificateStatusType.ocsp_multi_RESERVED
        for name, dtls, extension, msg_type in (
                ('no ocsp_response_list', False, (5, {'status_type': 2, 'response': DER}), CT),
                ('ocsp_multi by name', False, (5, {'status_type': 'ocsp_multi_RESERVED',
                                                   'ocsp_response_list': (DER,)}), CT),
                ('an ocsp_multi response of octets', False,
                 D.Extension(type=5, data=D.CertificateStatus(status_type=multi, response=DER)), CT),
                ('an ocsp response list', False,
                 D.Extension(type=5, data=D.CertificateStatus(status_type=ocsp, response=status.response)), CT),
                ('a request in a ServerHello', False, D.Extension(type=5, data=request), SH),
                ('a status in a DTLS Certificate', True, D.Extension(type=5, data=status), CT),
                ('a status in a ServerHello', False, D.Extension(type=5, data=status), SH),
        ):
            with self.subTest(case=name), mimic('wireshark'), self.assertRaises(ProtocolError):
                _proto(dtls=dtls)._make_tls_extensions([extension], msg_type=msg_type)  # pylint: disable=protected-access


class OtherValueTests(unittest.TestCase):
    """Unset, ``dpkt`` and ``scapy`` keep ``ocsp_multi`` raw and refuse to construct it, but a rebuild
    of what ``wireshark`` read passes."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_stays_raw_and_quiet(self) -> None:
        from pcapkit.utilities.logging import logger

        for value in (None, 'dpkt', 'scapy'):
            for dtls in (False, True):
                proto = _proto(dtls=dtls)
                for name, msg_type, body in (('a ClientHello request', CH, REQUEST),
                                             ('a Certificate status', CT, STATUS),
                                             ('a ClientHello status type alone', CH, b'\x02'),
                                             ('a Certificate status type alone', CT, b'\x02')):
                    with self.subTest(mimic=value, dtls=dtls, cell=name), mimic(value), capture(logger) as logs:
                        ext, = proto._read_tls_extensions(_ext(5, body), msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, body)
                        made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(5, body).hex())
                        self.assertEqual(logs.messages, [])

    def test_a_construction_refuses_it(self) -> None:
        from pcapkit.protocols.application.ssl.data import Extension
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto(dtls=False)
        for value in (None, 'dpkt', 'scapy'):
            for name, msg_type, _, model, kwargs in cells(dtls=False):
                for form, extension in (('keywords', (5, kwargs)), ('model', Extension(type=5, data=model)),
                                        ('keywords, no list', (5, {'status_type': 2}))):
                    with self.subTest(mimic=value, cell=name, form=form), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, 'no (request|response) structure'):
                        proto._make_tls_extensions([extension], msg_type=msg_type)  # pylint: disable=protected-access

    def test_a_rebuild_of_what_wireshark_read_passes(self) -> None:
        """A rebuild is never refused (#3234): ``from_data`` gives the octets, a fresh ``make`` refuses."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.ssl.data import Extension
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.contextvars import constructing
        from pcapkit.utilities.exceptions import ProtocolError

        wire = _client_hello(_ext(5, REQUEST))
        with mimic('wireshark'):
            parsed = TLS(wire, len(wire))
        self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
        with self.assertRaises(ProtocolError):
            object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303, content=parsed.info.content)
        # NOTE: a Certificate's body stays undecoded in a record, so its rebuild is
        # entered as ``from_data`` enters it.
        _, status = models()
        token = constructing.set('data')
        try:
            made = _proto(dtls=False)._make_tls_extensions([Extension(type=5, data=status)], msg_type=CT)  # pylint: disable=protected-access
        finally:
            constructing.reset(token)
        self.assertEqual(made.hex(), _ext(5, STATUS).hex())


if __name__ == '__main__':
    unittest.main()
