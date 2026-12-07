# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=wireshark``, a ``responder_id_list`` (RFC 6066 section 8) that is not
``ResponderID`` items is read by its length and kept as its octets, in ``status_request`` and in each
``status_request_v2`` item, as Wireshark skips it (#3336).

Wireshark's ``epan/dissectors/packet-tls-utils.c`` at v4.6.10 reads both through
``ssl_dissect_hnd_hello_ext_status_request``: ``responder_id_list_len`` by ``ssl_add_vector``, a
``PI_UNDECODED``/``PI_NOTE`` "Responder ID list is not implemented" note on any non-empty list,
that many octets skipped, then ``request_extensions_len``. tshark 4.6.10 reads every list here, in
v1 and v2 and for ``ocsp`` and ``ocsp_multi``, with that note alone, as it does on a well-formed
list; #3316 rules a note added whatever the value holds as no flag, so these read and build
silently. A list or ``request_extensions`` past the body, or octets after it, is flagged with
``malformed_buffer_too_small`` or ``malformed_trailing_data`` and stays raw.

Unset, and with ``dpkt``, a ``status_request`` body holding such a list stays raw, and a construction
refuses the list given as octets; a rebuild of what ``wireshark`` read passes. ``scapy`` reads it as
Scapy does, which ``test_tls_responder_id_list_scapy_3351_unit.py`` checks (#3351).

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
CH, SH = 1, 2
#: A ``ResponderID``: ``byKey``, a ``[2]``-tagged OCTET STRING (RFC 6960 section 4.2.1).
RESPONDER = b'\xa2\x06\x04\x04' + b'\x01\x02\x03\x04'
#: OCSP request ``Extensions``: an empty SEQUENCE, as far as the framing cares.
EXTENSIONS = b'\x30\x00'


def _ext(code: int, data: bytes) -> bytes:
    return code.to_bytes(2, 'big') + len(data).to_bytes(2, 'big') + data


def _vec(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, 'big') + data


#: Lists that are not ``ResponderID`` items, and the ``request_extensions`` after each: an item of
#: Length 5 with one octet left, one octet, the first again with extensions after it, and an item of
#: Length 9 holding the 8 octets of :data:`RESPONDER`.
LISTS = (
    ('an item past the list', b'\x00\x05\xaa', b''),
    ('a lone octet', b'\xaa', b''),
    ('extensions after it', b'\x00\x05\xaa', EXTENSIONS),
    ('a responder past the list', b'\x00\x09' + RESPONDER, b''),
)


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


def _body(code: int, status_type: int, octets: bytes, extensions: bytes) -> bytes:
    """The ``extension_data`` of a ``status_request`` (5), or of a ``status_request_v2`` (17) of one
    item, holding the list ``octets``."""
    request = _vec(octets) + _vec(extensions)
    if code == 5:
        return bytes([status_type]) + request
    return _vec(bytes([status_type]) + _vec(request))


def bodies(octets: bytes, extensions: bytes) -> 'list[tuple[str, int, int, bytes]]':
    """Each :func:`_body` of ``ocsp`` and of ``ocsp_multi`` holding the list ``octets``, as ``(name,
    extension type, status type, extension_data)``."""
    return [(name, code, status_type, _body(code, status_type, octets, extensions))
            for status_type in (1, 2) for name, code in (('status_request', 5), ('status_request_v2', 17))]


def model(code: int, status_type: int, octets: bytes, extensions: bytes) -> 'Any':
    """The decoded :func:`_body`, its list kept as ``octets``."""
    from pcapkit.const.tls.certificate_status_type import CertificateStatusType
    from pcapkit.protocols.application.ssl import data as D

    request = D.OCSPStatusRequest(responder_id_list=octets, request_extensions=extensions)
    kind = CertificateStatusType.get(status_type)
    if code == 5:
        return D.CertificateStatusRequest(status_type=kind, request=request)
    item = D.CertificateStatusRequestItemV2(status_type=kind, request_length=4 + len(octets) + len(extensions),
                                            request=request)
    return D.CertificateStatusRequestListV2(certificate_status_req_list=(item,))


class WiresharkReadTests(unittest.TestCase):
    """A list that is not ``ResponderID`` items reads as its octets, the fields after it decode, and
    the extension round-trips exactly, in either record layer."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_list_reads_as_its_octets(self) -> None:
        from pcapkit.utilities.logging import logger

        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for case, octets, extensions in LISTS:
                for name, code, status_type, body in bodies(octets, extensions):
                    with self.subTest(dtls=dtls, list=case, extension=name, status_type=status_type), \
                            mimic('wireshark'), capture(logger) as logs, warnings.catch_warnings():
                        warnings.simplefilter('error')
                        ext, = proto._read_tls_extensions(_ext(code, body), msg_type=CH)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, model(code, status_type, octets, extensions))
                        made = proto._make_tls_extensions([ext], msg_type=CH)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(code, body).hex())
                        self.assertEqual(logs.messages, [])

    def test_the_lengths_are_those_tshark_reads(self) -> None:
        """tshark 4.6.10 reads a status type of 1, a ``responder_id_list_len`` of 3 and a
        ``request_extensions_len`` of 2 from the list that has extensions after it."""
        _, octets, extensions = LISTS[2]
        _, code, _, body = bodies(octets, extensions)[0]
        with mimic('wireshark'):
            ext, = _proto(dtls=False)._read_tls_extensions(_ext(code, body), msg_type=CH)  # pylint: disable=protected-access
        self.assertEqual(int(ext.data.status_type), 1)
        self.assertEqual(len(ext.data.request.responder_id_list), 3)
        self.assertEqual(len(ext.data.request.request_extensions), 2)
        self.assertEqual(int.from_bytes(body[1:3], 'big'), len(octets))

    def test_a_list_of_items_keeps_them(self) -> None:
        """A list that is ``ResponderID`` items decodes them, an empty one among them, as before."""
        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for case, responders in (('one item', (RESPONDER,)), ('two items', (RESPONDER, b'\x01')),
                                     ('an empty item', (b'',)), ('no item', ())):
                octets = b''.join(map(_vec, responders))
                for name, code, status_type, body in bodies(octets, EXTENSIONS):
                    with self.subTest(dtls=dtls, list=case, extension=name, status_type=status_type), \
                            mimic('wireshark'), warnings.catch_warnings():
                        warnings.simplefilter('error')
                        ext, = proto._read_tls_extensions(_ext(code, body), msg_type=CH)  # pylint: disable=protected-access
                        request = ext.data.request if code == 5 else ext.data.certificate_status_req_list[0].request
                        self.assertEqual(request.responder_id_list, responders)
                        self.assertEqual(request.request_extensions, EXTENSIONS)
                        made = proto._make_tls_extensions([ext], msg_type=CH)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(code, body).hex())

    def test_a_body_wireshark_flags_stays_raw_and_quiet(self) -> None:
        """``ssl_add_vector`` flags a vector past the body, and ``ssl_end_vector`` the octets after it."""
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        for name, code, body in (
                ('a list past the body', 5, b'\x01' + b'\x00\x09' + b'\x00\x05\xaa' + _vec(b'')),
                ('extensions past the body', 5, b'\x01' + _vec(b'\x00\x05\xaa') + b'\x00\x05' + EXTENSIONS),
                ('no extensions length', 5, b'\x01' + _vec(b'\x00\x05\xaa')),
                ('an octet after the request', 5, b'\x01' + _vec(b'\x00\x05\xaa') + _vec(b'') + b'\x00'),
                ('extensions past an item', 17, _vec(b'\x01' + _vec(b'\x00\x09' + RESPONDER + _vec(b'')))),
        ):
            with self.subTest(case=name), mimic('wireshark'), capture(logger) as logs:
                ext, = proto._read_tls_extensions(_ext(code, body), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, body)
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=CH), _ext(code, body))  # pylint: disable=protected-access
                self.assertEqual(logs.messages, [])

    def test_a_record_round_trips_silently(self) -> None:
        """A ``ClientHello`` record: parse, ``from_data`` and ``from_fields`` give its octets, quietly."""
        from pcapkit.protocols.application.tls.protocol import TLS

        _, octets, extensions = LISTS[2]
        for name, code, status_type, body in bodies(octets, extensions):
            wire = _client_hello(_ext(code, body))
            with self.subTest(extension=name, status_type=status_type), mimic('wireshark'), \
                    warnings.catch_warnings():
                warnings.simplefilter('error')
                parsed = TLS(wire, len(wire))
                ext, = parsed.info.content[0].body.extensions
                self.assertEqual(ext.data, model(code, status_type, octets, extensions))
                self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                built = TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content)
                self.assertEqual(bytes(built).hex(), wire.hex())


class WiresharkMakeTests(unittest.TestCase):
    """Keyword arguments build a list given as its octets, with a status type given as a member or an
    :class:`int`."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_make_then_parse_is_byte_exact(self) -> None:
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType

        _, octets, extensions = LISTS[2]
        for dtls in (False, True):
            proto = _proto(dtls=dtls)
            for status_type in (1, 2):
                for form in (status_type, CertificateStatusType.get(status_type)):
                    with self.subTest(dtls=dtls, status_type=form), mimic('wireshark'):
                        kwargs = {'status_type': form, 'responder_id_list': octets, 'request_extensions': extensions}
                        made = proto._make_tls_extensions([(5, kwargs)], msg_type=CH)  # pylint: disable=protected-access
                        body = bytes([status_type]) + _vec(octets) + _vec(extensions)
                        self.assertEqual(made.hex(), _ext(5, body).hex())
                        ext, = proto._read_tls_extensions(made, msg_type=CH)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, model(5, status_type, octets, extensions))

    def test_a_v2_item_builds_from_its_model(self) -> None:
        from pcapkit.protocols.application.ssl import data as D

        _, octets, extensions = LISTS[2]
        for status_type in (1, 2):
            listed = model(17, status_type, octets, extensions).certificate_status_req_list
            with self.subTest(status_type=status_type), mimic('wireshark'):
                made = _proto(dtls=False)._make_tls_extensions(  # pylint: disable=protected-access
                    [(17, {'certificate_status_req_list': listed})], msg_type=CH)
                self.assertEqual(made.hex(), _ext(17, _body(17, status_type, octets, extensions)).hex())
                ext, = _proto(dtls=False)._read_tls_extensions(made, msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, D.CertificateStatusRequestListV2(certificate_status_req_list=listed))

    def test_an_item_too_long_for_the_list_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import StructError

        for responders in ((bytes(0x10000),), bytes(0x10000)):
            with self.subTest(octets=isinstance(responders, bytes)), mimic('wireshark'), \
                    self.assertRaises(StructError):
                _proto(dtls=False)._make_tls_extensions(  # pylint: disable=protected-access
                    [(5, {'responder_id_list': responders})], msg_type=CH)


class OtherValueTests(unittest.TestCase):
    """Unset and ``dpkt`` keep a ``status_request`` holding such a list raw and refuse to construct the
    list as octets, but a rebuild of what ``wireshark`` read passes, quietly."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_it_stays_raw_and_quiet(self) -> None:
        from pcapkit.utilities.logging import logger

        proto = _proto(dtls=False)
        for value in (None, 'dpkt'):
            for case, octets, extensions in LISTS:
                for name, code, status_type, body in bodies(octets, extensions):
                    with self.subTest(mimic=value, list=case, extension=name, status_type=status_type), \
                            mimic(value), capture(logger) as logs:
                        ext, = proto._read_tls_extensions(_ext(code, body), msg_type=CH)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, body)
                        made = proto._make_tls_extensions([ext], msg_type=CH)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(code, body).hex())
                        self.assertEqual(logs.messages, [])

    def test_a_construction_refuses_the_octets(self) -> None:
        from pcapkit.protocols.application.ssl.data import Extension
        from pcapkit.utilities.exceptions import ProtocolError

        _, octets, extensions = LISTS[2]
        proto = _proto(dtls=False)
        for value in (None, 'dpkt'):
            for form, extension in (
                    ('keywords', (5, {'responder_id_list': octets, 'request_extensions': extensions})),
                    ('model', Extension(type=5, data=model(5, 1, octets, extensions))),
            ):
                with self.subTest(mimic=value, form=form), mimic(value), \
                        self.assertRaisesRegex(ProtocolError, r'\[Extension 5\] no ResponderID structure'):
                    proto._make_tls_extensions([extension], msg_type=CH)  # pylint: disable=protected-access

    def test_a_rebuild_of_what_wireshark_read_passes(self) -> None:
        """A rebuild is never refused (#3234): ``from_data`` gives the octets, quietly, and
        ``from_fields`` refuses them."""
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        _, octets, extensions = LISTS[2]
        wire = _client_hello(_ext(5, _body(5, 1, octets, extensions)))
        with mimic('wireshark'):
            parsed = TLS(wire, len(wire))
        for value in (None, 'dpkt'):
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings():
                warnings.simplefilter('error')
                self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                with self.assertRaisesRegex(ProtocolError, 'no ResponderID structure'):
                    TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content)


class EmptyOctetsTests(unittest.TestCase):
    """Empty octets are the empty list, which builds under every value and reads back as ``()``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_empty_octets_build_as_no_responder(self) -> None:
        from pcapkit.protocols.application.ssl import data as D

        proto = _proto(dtls=False)
        wire = _ext(5, _body(5, 1, b'', EXTENSIONS))
        self.assertEqual(wire.hex(), '0005000701000000023000')
        request = D.OCSPStatusRequest(responder_id_list=b'', request_extensions=EXTENSIONS)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for form, extension in (
                    ('keywords', (5, {'responder_id_list': b'', 'request_extensions': EXTENSIONS})),
                    ('model', D.Extension(type=5, data=D.CertificateStatusRequest(status_type=1, request=request))),
            ):
                with self.subTest(mimic=value, form=form), mimic(value):
                    made = proto._make_tls_extensions([extension], msg_type=CH)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), wire.hex())
                    ext, = proto._read_tls_extensions(made, msg_type=CH)  # pylint: disable=protected-access
                    self.assertEqual(ext.data.request.responder_id_list, ())

    def test_a_v2_item_of_empty_octets_builds(self) -> None:
        from pcapkit.protocols.application.ssl import data as D

        item = D.CertificateStatusRequestItemV2(status_type=1, request_length=6, request=D.OCSPStatusRequest(
            responder_id_list=b'', request_extensions=EXTENSIONS))
        with mimic('wireshark'):
            made = _proto(dtls=False)._make_tls_extensions(  # pylint: disable=protected-access
                [(17, {'certificate_status_req_list': (item,)})], msg_type=CH)
            self.assertEqual(made.hex(), _ext(17, _body(17, 1, b'', EXTENSIONS)).hex())
            ext, = _proto(dtls=False)._read_tls_extensions(made, msg_type=CH)  # pylint: disable=protected-access
            self.assertEqual(ext.data.certificate_status_req_list[0].request.responder_id_list, ())


class RuleTests(unittest.TestCase):
    """The empty ``ResponderID`` rule reads the items alone, not the octets of a list kept whole."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_octets_hold_no_empty_responder(self) -> None:
        """``00 05 aa`` holds a zero octet, which is no empty ``ResponderID``."""
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.protocols.application.ssl import data as D
        from pcapkit.protocols.application.ssl.protocol import _extension_rules

        _, octets, extensions = LISTS[2]
        empty = D.CertificateStatusRequest(status_type=1, request=D.OCSPStatusRequest(
            responder_id_list=(b'',), request_extensions=b''))
        for name, data, rules in (('the octets', model(5, 1, octets, extensions), []),
                                  ('an empty item', empty, [('invalid ResponderID: empty', (), ())])):
            with self.subTest(case=name):
                self.assertEqual(list(_extension_rules(ExtensionType.status_request, data)), rules)


if __name__ == '__main__':
    unittest.main()
