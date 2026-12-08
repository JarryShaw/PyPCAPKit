# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=wireshark``, a ``ClientHello``'s ``status_request_v2`` (RFC 6961 section 2.2,
extension 17) decodes and builds as Wireshark reads it (#3309).

Wireshark's ``epan/dissectors/packet-tls-utils.c`` at v4.6.10 reads it from the
``SSL_HND_HELLO_EXT_STATUS_REQUEST_V2`` case of ``ssl_dissect_hnd_extension``, in a ``ClientHello``
of either record layer, through ``ssl_dissect_hnd_hello_ext_status_request_v2``: a
``certificate_status_req_list<1..2^16-1>`` read by ``ssl_add_vector``, whose items
``ssl_dissect_hnd_hello_ext_status_request`` reads with ``has_length``. An item is a ``status_type``
and a ``request_length``, then an ``OCSPStatusRequest`` for ``ocsp`` and ``ocsp_multi``, read by its
own vectors whatever ``request_length`` says; another type reads nothing more, so its request is read
as the items after it. An empty list is flagged with ``malformed_vector_length`` (``PI_WARN``) and read
on, which #3316 rules as unset: it warns on a parse and is refused on a construction.

Unset, and with ``dpkt`` or ``scapy``, the body stays raw: RFC 9846 section 4.5.1.1 deprecates it,
``dpkt.ssl.parse_extensions`` keeps every body raw, and Scapy's ``_tls_ext_cls`` has no class for it.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.utilities._harness import capture

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Handshake message codes (RFC 9846 section 4).
CH, SH, EE = 1, 2, 8
#: A ``ResponderID``: ``byKey``, a ``[2]``-tagged OCTET STRING (RFC 6960 section 4.2.1).
RESPONDER = b'\xa2\x06\x04\x04' + b'\x01\x02\x03\x04'
#: OCSP request ``Extensions``: an empty SEQUENCE, as far as the framing cares.
EXTENSIONS = b'\x30\x00'


def _ext(code: int, data: bytes) -> bytes:
    return code.to_bytes(2, 'big') + len(data).to_bytes(2, 'big') + data


def _vec(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, 'big') + data


def _item(status_type: int, request: bytes, request_length: 'Optional[int]' = None) -> bytes:
    """A ``CertificateStatusRequestItemV2``, its ``request_length`` that of ``request`` unless given."""
    length = len(request) if request_length is None else request_length
    return bytes([status_type]) + length.to_bytes(2, 'big') + request


#: An ``OCSPStatusRequest`` naming one responder, and one naming none.
REQUEST = _vec(_vec(RESPONDER)) + _vec(EXTENSIONS)
BARE = _vec(b'') + _vec(b'')
#: A list of an ``ocsp_multi`` item, an ``ocsp`` one, and one of an unassigned type, 7, with no request.
LIST = _vec(_item(2, REQUEST) + _item(1, BARE) + _item(7, b''))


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


def items() -> 'tuple[Any, ...]':
    """The decoded items of :data:`LIST`."""
    from pcapkit.const.tls.certificate_status_type import CertificateStatusType
    from pcapkit.protocols.application.ssl import data as D

    return (
        D.CertificateStatusRequestItemV2(
            status_type=CertificateStatusType.ocsp_multi_RESERVED, request_length=len(REQUEST),
            request=D.OCSPStatusRequest(responder_id_list=(RESPONDER,), request_extensions=EXTENSIONS)),
        D.CertificateStatusRequestItemV2(
            status_type=CertificateStatusType.ocsp, request_length=len(BARE),
            request=D.OCSPStatusRequest(responder_id_list=(), request_extensions=b'')),
        D.CertificateStatusRequestItemV2(status_type=CertificateStatusType.get(7), request_length=0, request=None),
    )


def model() -> 'Any':
    """The decoded :data:`LIST`."""
    from pcapkit.protocols.application.ssl import data as D

    return D.CertificateStatusRequestListV2(certificate_status_req_list=items())


class WiresharkReadTests(unittest.TestCase):
    """A ``ClientHello``'s list reads as Wireshark reads it, and round-trips exactly, in either record layer."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_client_hello_decodes_the_list(self) -> None:
        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            with self.subTest(dtls=dtls), mimic('wireshark'):
                ext, = proto._read_tls_extensions(_ext(17, LIST), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, model())
                made = proto._make_tls_extensions([ext], msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), _ext(17, LIST).hex())

    def test_the_fields_are_rfc_6961_s(self) -> None:
        """The list's length covers each item, and each item's ``request_length`` its request."""
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType

        with mimic('wireshark'):
            ext, = _proto(dtls=False)._read_tls_extensions(_ext(17, LIST), msg_type=CH)  # pylint: disable=protected-access
        multi, ocsp, other = ext.data.certificate_status_req_list
        self.assertEqual(int.from_bytes(LIST[:2], 'big'), len(LIST) - 2)
        self.assertEqual((int(multi.status_type), int(ocsp.status_type), int(other.status_type)), (2, 1, 7))
        self.assertIs(multi.status_type, CertificateStatusType.ocsp_multi_RESERVED)
        self.assertEqual(multi.request_length, 2 + 2 + len(RESPONDER) + 2 + len(EXTENSIONS))
        self.assertEqual(ocsp.request_length, 4)
        self.assertEqual(multi.request.responder_id_list, (RESPONDER,))

    def test_the_request_length_is_not_checked(self) -> None:
        """``ssl_dissect_hnd_hello_ext_status_request`` reads the length and moves on: a request is read by
        its own vectors, and another type's request as the items after it."""
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        unassigned = CertificateStatusType.get(9)
        for name, body, read in (
                ('an ocsp request_length of 0', _vec(_item(1, BARE, 0)), ((1, 0, True),)),
                ('an ocsp_multi request_length past its request', _vec(_item(2, BARE, 0xFFFF)), ((2, 0xFFFF, True),)),
                ('an unassigned type with a request', _vec(_item(9, _item(9, b''), 3)), ((9, 3, False), (9, 0, False))),
        ):
            with self.subTest(case=name), mimic('wireshark'), capture(logger) as logs:
                ext, = proto._read_tls_extensions(_ext(17, body), msg_type=CH)  # pylint: disable=protected-access
                got = tuple((int(item.status_type), item.request_length, item.request is not None)
                            for item in ext.data.certificate_status_req_list)
                self.assertEqual(got, read)
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=CH), _ext(17, body))  # pylint: disable=protected-access
                self.assertEqual(logs.messages, [])
        self.assertEqual(ext.data.certificate_status_req_list[0].status_type, unassigned)

    def test_another_message_reads_it_empty(self) -> None:
        """Its ``case`` reads nothing outside a ``ClientHello``, so an empty body is empty there."""
        from pcapkit.protocols.application.ssl.data import Empty

        proto = _proto(dtls=False)
        with mimic('wireshark'):
            for msg_type in (SH, EE):
                with self.subTest(message=msg_type):
                    ext, = proto._read_tls_extensions(_ext(17, b''), msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, Empty())
                    self.assertEqual(proto._make_tls_extensions([(17, {})], msg_type=msg_type), _ext(17, b''))  # pylint: disable=protected-access
                    ext, = proto._read_tls_extensions(_ext(17, LIST), msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, LIST)

    def test_a_body_the_structure_does_not_take_stays_raw(self) -> None:
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        # NOTE: one octet cuts the list's length, which ssl_add_vector flags (#3447).
        with mimic('wireshark'), capture(logger) as logs:
            ext, = proto._read_tls_extensions(_ext(17, b'\x00'), msg_type=CH)  # pylint: disable=protected-access
        self.assertEqual(ext.data, b'\x00')
        self.assertEqual(logs.messages, [('WARNING', 'TLS 1.2: [Extension 17] invalid certificate_status_req_list: '
                                                     'length cut')])
        # NOTE: a list length disagreeing with the body is flagged by ssl_add_vector or ssl_end_vector (#3490).
        for name, body, flagged in (
                ('a list past the body', b'\x00\x09' + _item(1, BARE),
                 'invalid certificate_status_req_list: length 9 runs past the 7 octets left'),
                ('a status type alone', _vec(b'\x01'), None),
                ('a request past its list', _vec(_item(1, BARE)[:-1]), None),
                ('a responder past its list', _vec(_item(1, b'\x00\x09' + RESPONDER + _vec(b''))), None),
                ('octets after the list', LIST + b'\x00',
                 'invalid extension_data: 1 octets after certificate_status_req_list'),
        ):
            with self.subTest(case=name), mimic('wireshark'), capture(logger) as logs:
                ext, = proto._read_tls_extensions(_ext(17, body), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, body)
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=CH), _ext(17, body))  # pylint: disable=protected-access
                warned = [] if flagged is None else [('WARNING', f'TLS 1.2: [Extension 17] {flagged}')]
                self.assertEqual(logs.messages, warned)

    def test_an_empty_list_warns_and_is_refused_on_a_construction(self) -> None:
        """``ssl_add_vector`` flags a list under its minimum of 1 and reads on, which is as unset (#3316)."""
        from pcapkit.protocols.application.ssl.data import CertificateStatusRequestListV2
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        wire = _client_hello(_ext(17, _vec(b'')))
        pattern = r'\[Extension 17\] invalid certificate_status_req_list: empty'
        with mimic('wireshark'):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                parsed = TLS(wire, len(wire))
                rebuilt = TLS.from_data(parsed.info)
            messages = [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]
            self.assertEqual(len(messages), 2, messages)
            for message in messages:
                self.assertRegex(message, pattern)
            ext, = parsed.info.content[0].body.extensions
            self.assertEqual(ext.data, CertificateStatusRequestListV2(certificate_status_req_list=()))
            self.assertEqual(rebuilt.data, wire)
            with self.assertRaisesRegex(ProtocolError, pattern):
                TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content)

    def test_a_list_is_silent_and_builds(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.warnings import ProtocolWarning

        wire = _client_hello(_ext(17, LIST))
        with mimic('wireshark'), warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            parsed = TLS(wire, len(wire))
            self.assertEqual(parsed.info.content[0].body.extensions[0].data, model())
            self.assertEqual(TLS.from_data(parsed.info).data, wire)
            self.assertEqual(TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content).data, wire)


class WiresharkMakeTests(unittest.TestCase):
    """Keyword arguments build a ``ClientHello``'s list, taking a member or an :class:`int`, and what has
    no structure is refused."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_make_then_parse_is_byte_exact(self) -> None:
        from pcapkit.protocols.application.ssl import data as D

        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for form in ('member', 'int'):
                listed = tuple(item if form == 'member' else D.CertificateStatusRequestItemV2(
                    status_type=int(item.status_type), request_length=item.request_length, request=item.request)
                    for item in items())
                with self.subTest(dtls=dtls, form=form), mimic('wireshark'):
                    made = proto._make_tls_extensions([(17, {'certificate_status_req_list': listed})], msg_type=CH)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), _ext(17, LIST).hex())
                    ext, = proto._read_tls_extensions(made, msg_type=CH)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, model())

    def test_a_record_round_trips(self) -> None:
        """A ``ClientHello`` record: parse, ``from_data`` and ``make`` from its data or from keyword
        arguments all give its octets."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ClientHello, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = _client_hello(_ext(17, LIST))
        body = ClientHello(version=0x0303, random=bytes(range(32)), session_id=b'', cookie=None,
                           cipher_suites=(0x1301,), compression_methods=(0,),
                           extensions=((17, {'certificate_status_req_list': items()}),))
        content = (Handshake(msg_type=HandshakeType.client_hello, length=0, body=body),)
        with mimic('wireshark'):
            parsed = TLS(wire, len(wire))
            ext, = parsed.info.content[0].body.extensions
            self.assertEqual(ext.data, model())
            self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
            made = object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303,
                                            content=parsed.info.content)
            self.assertEqual(bytes(made).hex(), wire.hex())
            built = TLS(content_type=ContentType.handshake, version=0x0303, content=content)
            self.assertEqual(bytes(built).hex(), wire.hex())
            ext, = TLS(bytes(built), len(wire)).info.content[0].body.extensions
            self.assertEqual(ext.data, model())

    def test_what_has_no_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.ssl import data as D
        from pcapkit.utilities.exceptions import ProtocolError

        multi, _, other = items()
        for name, extension, msg_type, pattern in (
                ('a request for an unassigned type', (17, {'certificate_status_req_list': (
                    D.CertificateStatusRequestItemV2(status_type=7, request_length=4, request=multi.request),)}),
                 CH, 'status type 7 has no request'),
                ('no request for ocsp_multi', (17, {'certificate_status_req_list': (
                    D.CertificateStatusRequestItemV2(status_type=2, request_length=0, request=None),)}),
                 CH, 'status type 2 takes a request'),
                ('a list in a ServerHello', D.Extension(type=17, data=model()), SH, 'no status_request_v2 structure'),
                ('a list in a Finished', (17, {'certificate_status_req_list': (other,)}), 20,
                 'no status_request_v2 structure'),
                ('empty in a Finished', D.Extension(type=17, data=D.Empty()), 20, 'no status_request_v2 structure'),
        ):
            with self.subTest(case=name), mimic('wireshark'), self.assertRaisesRegex(ProtocolError, pattern):
                _proto(dtls=False)._make_tls_extensions([extension], msg_type=msg_type)  # pylint: disable=protected-access


class OtherValueTests(unittest.TestCase):
    """Unset, ``dpkt`` and ``scapy`` keep the list raw and refuse to construct it, but a rebuild of what
    ``wireshark`` read passes."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_stays_raw_and_quiet(self) -> None:
        from pcapkit.utilities.logging import logger

        for value in (None, 'dpkt', 'scapy'):
            for dtls in (False, True):
                proto = _proto(dtls=dtls)
                for name, msg_type, body in (('a ClientHello list', CH, LIST), ('an empty list', CH, _vec(b'')),
                                             ('a ServerHello', SH, b'')):
                    with self.subTest(mimic=value, dtls=dtls, cell=name), mimic(value), capture(logger) as logs:
                        ext, = proto._read_tls_extensions(_ext(17, body), msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, body)
                        made = proto._make_tls_extensions([ext], msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(17, body).hex())
                        self.assertEqual(logs.messages, [])

    def test_a_construction_refuses_it(self) -> None:
        from pcapkit.protocols.application.ssl.data import Empty, Extension
        from pcapkit.utilities.exceptions import ProtocolError

        proto = _proto(dtls=False)
        for value in (None, 'dpkt', 'scapy'):
            for form, extension, msg_type in (
                    ('keywords', (17, {'certificate_status_req_list': items()}), CH),
                    ('model', Extension(type=17, data=model()), CH),
                    ('empty', Extension(type=17, data=Empty()), SH),
            ):
                with self.subTest(mimic=value, form=form), mimic(value), \
                        self.assertRaisesRegex(ProtocolError, 'no status_request_v2 structure'):
                    proto._make_tls_extensions([extension], msg_type=msg_type)  # pylint: disable=protected-access

    def test_a_rebuild_of_what_wireshark_read_passes(self) -> None:
        """A rebuild is never refused (#3234): ``from_data`` gives the octets, a fresh ``make`` refuses."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.ssl.data import Empty, Extension
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.contextvars import constructing
        from pcapkit.utilities.exceptions import ProtocolError

        wire = _client_hello(_ext(17, LIST))
        with mimic('wireshark'):
            parsed = TLS(wire, len(wire))
        self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
        with self.assertRaises(ProtocolError):
            object.__new__(TLS).make(content_type=ContentType.handshake, version=0x0303, content=parsed.info.content)
        # NOTE: a ServerHello's empty one, rebuilt as ``from_data`` enters it.
        token = constructing.set('data')
        try:
            made = _proto(dtls=False)._make_tls_extensions([Extension(type=17, data=Empty())], msg_type=SH)  # pylint: disable=protected-access
        finally:
            constructing.reset(token)
        self.assertEqual(made.hex(), _ext(17, b'').hex())


if __name__ == '__main__':
    unittest.main()
