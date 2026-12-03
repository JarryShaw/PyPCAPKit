# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=scapy``, a ``status_request``'s ``ocsp`` request reads and builds as Scapy's
``TLS_Ext_CSR`` reads it (#3351).

Scapy 2.7.0's ``scapy/layers/tls/extensions.py``: ``_StatusReqField.m2i`` reads status type 1 as an
``OCSPStatusRequest``. Its ``respid`` is a ``PacketListField`` of ``ResponderID`` sized by
``respidlen``, which keeps an item the list ends inside as far as it goes, so ``00 05 aa`` is
``ResponderID(respidlen=5, respid=b'\\xaa')``, and octets too few for an item's length as ``Raw``, so
``aa`` is ``Raw``. Its ``reqext`` is a ``PacketField`` of ``X509_Extensions`` with no length, which
takes the octets left whatever ``reqextlen`` says. A request too short for ``respidlen``'s list and
``reqextlen`` fails its ``FieldLenField``, and ``_StatusReqField`` keeps it as ``Raw``. Scapy logs
nothing of any of it, and ``bytes()`` gives each input back.

So under ``scapy`` the list is kept as its octets where they are not ``ResponderID`` items, the
``request_extensions`` are the octets left, and a request whose ``request_extensions_length``
disagrees with them keeps its octets as ``__declared__``, which its rebuild writes. A request Scapy
reads as ``Raw`` stays raw, as do the status type alone (Scapy's empty ``req``), ``ocsp_multi``,
``status_request_v2`` and a DTLS record's. :class:`ScapyAgreementTests` checks each reading against
an installed Scapy.

"""
from __future__ import annotations

import contextlib
import importlib.util
import random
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

HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Handshake message codes (RFC 9846 section 4), of messages Scapy reads extensions in (#3264).
CH, SH, CT = 1, 2, 11
MESSAGES = (CH, SH, CT)
#: A ``ResponderID``: ``byKey``, a ``[2]``-tagged OCTET STRING (RFC 6960 section 4.2.1).
RESPONDER = b'\xa2\x06\x04\x04' + b'\x01\x02\x03\x04'
#: OCSP request ``Extensions``: an empty SEQUENCE, as far as the framing cares.
EXTENSIONS = b'\x30\x00'


def _vec(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, 'big') + data


def _ext(code: int, data: bytes) -> bytes:
    return code.to_bytes(2, 'big') + _vec(data)


#: Lists that are not ``ResponderID`` items, and the ``request_extensions`` after each.
LISTS = (
    ('an item past the list', b'\x00\x05\xaa', b''),
    ('a lone octet', b'\xaa', b''),
    ('extensions after it', b'\x00\x05\xaa', EXTENSIONS),
    ('a responder past the list', b'\x00\x09' + RESPONDER, b''),
    ('an octet after an item', _vec(RESPONDER) + b'\xaa', EXTENSIONS),
)

#: Requests whose ``request_extensions_length`` disagrees with the octets after it, each with the
#: list and ``request_extensions`` Scapy reads from it.
DECLARED = (
    ('extensions past the body', _vec(b'\x00\x05\xaa') + b'\x00\x05' + EXTENSIONS, b'\x00\x05\xaa', EXTENSIONS),
    ('an octet after the request', _vec(b'\x00\x05\xaa') + _vec(b'') + b'\x00', b'\x00\x05\xaa', b'\x00'),
    ('extensions past a list of items', _vec(_vec(RESPONDER)) + b'\x00\x09' + EXTENSIONS, (RESPONDER,),
     EXTENSIONS),
    ('extensions under their octets', _vec(b'') + b'\x00\x01' + EXTENSIONS, (), EXTENSIONS),
)

#: Bodies Scapy reads no ``OCSPStatusRequest`` from, as ``(name, extension type, extension_data)``.
RAW = (
    ('a list past the body', 5, b'\x01' + b'\x00\x09' + b'\x00\x05\xaa' + _vec(b'')),
    ('no extensions length', 5, b'\x01' + _vec(b'\x00\x05\xaa')),
    ('half an extensions length', 5, b'\x01' + _vec(b'\x00\x05\xaa') + b'\x00'),
    ('half a list length', 5, b'\x01\x00'),
    ('the status type alone', 5, b'\x01'),
    ('ocsp_multi', 5, b'\x02' + _vec(b'\x00\x05\xaa') + _vec(b'')),
    ('status_request_v2', 17, _vec(b'\x01' + _vec(_vec(b'\x00\x05\xaa') + _vec(b'')))),
)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def silent() -> 'Iterator[Any]':
    """Fail on any warning, and capture what :mod:`pcapkit` logs."""
    from pcapkit.utilities.logging import logger

    with capture(logger) as logs, warnings.catch_warnings():
        warnings.simplefilter('error')
        yield logs


def _proto(*, dtls: bool = False) -> 'Any':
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


def _body(octets: bytes, extensions: bytes) -> bytes:
    """The ``extension_data`` of an ``ocsp`` ``status_request`` holding the list ``octets``."""
    return b'\x01' + _vec(octets) + _vec(extensions)


def model(responders: 'tuple[bytes, ...] | bytes', extensions: bytes, declared: 'Optional[bytes]' = None) -> 'Any':
    """The decoded ``ocsp`` ``status_request``, keeping ``declared`` octets where given."""
    from pcapkit.const.tls.certificate_status_type import CertificateStatusType
    from pcapkit.corekit.schema.declared_length import keep_declared
    from pcapkit.protocols.application.ssl import data as D

    request = keep_declared(D.OCSPStatusRequest(responder_id_list=responders, request_extensions=extensions),
                            declared)
    return D.CertificateStatusRequest(status_type=CertificateStatusType.ocsp, request=request)


class ScapyReadTests(unittest.TestCase):
    """Each request reads as Scapy reads it, silently, and the extension round-trips exactly."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_the_list_reads_as_its_octets(self) -> None:
        from pcapkit.corekit.schema.declared_length import replay_declared

        proto = _proto()
        for msg_type in MESSAGES:
            for case, octets, extensions in LISTS:
                wire = _ext(5, _body(octets, extensions))
                with self.subTest(message=msg_type, list=case), mimic('scapy'), silent() as logs:
                    ext, = proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, model(octets, extensions))
                    self.assertIsNone(replay_declared(ext.data.request))
                    self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type).hex(), wire.hex())  # pylint: disable=protected-access
                    self.assertEqual(logs.messages, [])

    def test_the_lengths_are_those_scapy_reads(self) -> None:
        """Scapy reads a ``respidlen`` of 3 and a ``reqextlen`` of 2 from the list that has
        extensions after it."""
        _, octets, extensions = LISTS[2]
        body = _body(octets, extensions)
        with mimic('scapy'):
            ext, = _proto()._read_tls_extensions(_ext(5, body), msg_type=CH)  # pylint: disable=protected-access
        self.assertEqual((int.from_bytes(body[1:3], 'big'), int.from_bytes(body[6:8], 'big')), (3, 2))
        self.assertEqual(len(ext.data.request.responder_id_list), 3)
        self.assertEqual(len(ext.data.request.request_extensions), 2)

    def test_a_list_of_items_keeps_them(self) -> None:
        """A list that is ``ResponderID`` items decodes them, an empty one among them read silently,
        as Scapy checks none."""
        proto = _proto()
        for case, responders in (('one item', (RESPONDER,)), ('two items', (RESPONDER, b'\x01')),
                                 ('an empty item', (b'',)), ('no item', ())):
            wire = _ext(5, _body(b''.join(map(_vec, responders)), EXTENSIONS))
            with self.subTest(list=case), mimic('scapy'), silent():
                ext, = proto._read_tls_extensions(wire, msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, model(responders, EXTENSIONS))
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=CH).hex(), wire.hex())  # pylint: disable=protected-access

    def test_the_extensions_take_the_octets_left(self) -> None:
        """``reqext`` reads to the end of the request, so a ``reqextlen`` past it or short of it
        decodes, the request keeping its octets for the rebuild."""
        from pcapkit.corekit.schema.declared_length import replay_declared

        proto = _proto()
        for msg_type in MESSAGES:
            for case, request, responders, extensions in DECLARED:
                wire = _ext(5, b'\x01' + request)
                with self.subTest(message=msg_type, request=case), mimic('scapy'), silent() as logs:
                    ext, = proto._read_tls_extensions(wire, msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, model(responders, extensions, request))
                    self.assertEqual(replay_declared(ext.data.request), request)
                    self.assertEqual(proto._make_tls_extensions([ext], msg_type=msg_type).hex(), wire.hex())  # pylint: disable=protected-access
                    self.assertEqual(logs.messages, [])

    def test_a_body_scapy_reads_no_request_from_stays_raw(self) -> None:
        proto = _proto()
        for case, code, body in RAW:
            with self.subTest(case=case), mimic('scapy'), silent() as logs:
                ext, = proto._read_tls_extensions(_ext(code, body), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, body)
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=CH), _ext(code, body))  # pylint: disable=protected-access
                self.assertEqual(logs.messages, [])

    def test_a_dtls_record_is_as_unset(self) -> None:
        """Scapy dissects no DTLS, so a DTLS record keeps such a body raw."""
        proto = _proto(dtls=True)
        bodies = [_body(octets, extensions) for _, octets, extensions in LISTS]
        bodies += [b'\x01' + request for _, request, _, _ in DECLARED]
        for body in bodies:
            with self.subTest(body=body.hex()), mimic('scapy'), silent():
                ext, = proto._read_tls_extensions(_ext(5, body), msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, body)

    def test_a_record_round_trips_silently(self) -> None:
        """A ``ClientHello`` record: parse, ``from_data`` and ``from_fields`` give its octets, quietly."""
        from pcapkit.protocols.application.tls.protocol import TLS

        _, octets, extensions = LISTS[2]
        _, request, responders, declared = DECLARED[0]
        for case, body, data in (('octets', _body(octets, extensions), model(octets, extensions)),
                                 ('declared', b'\x01' + request, model(responders, declared, request))):
            wire = _client_hello(_ext(5, body))
            with self.subTest(case=case), mimic('scapy'), silent():
                parsed = TLS(wire, len(wire))
                ext, = parsed.info.content[0].body.extensions
                self.assertEqual(ext.data, data)
                self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                built = TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content)
                self.assertEqual(bytes(built).hex(), wire.hex())


class ScapyMakeTests(unittest.TestCase):
    """Under ``scapy``, keyword arguments build a list given as its octets, with a status type given
    as a member or an :class:`int`, and a model builds a request keeping its octets."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_make_then_parse_is_byte_exact(self) -> None:
        from pcapkit.const.tls.certificate_status_type import CertificateStatusType

        proto = _proto()
        for msg_type in MESSAGES:
            for case, octets, extensions in LISTS:
                for form in (1, CertificateStatusType.ocsp):
                    with self.subTest(message=msg_type, list=case, status_type=form), mimic('scapy'), silent():
                        kwargs = {'status_type': form, 'responder_id_list': octets, 'request_extensions': extensions}
                        made = proto._make_tls_extensions([(5, kwargs)], msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(made.hex(), _ext(5, _body(octets, extensions)).hex())
                        ext, = proto._read_tls_extensions(made, msg_type=msg_type)  # pylint: disable=protected-access
                        self.assertEqual(ext.data, model(octets, extensions))

    def test_a_request_keeping_its_octets_builds_from_its_model(self) -> None:
        from pcapkit.protocols.application.ssl.data import Extension

        proto = _proto()
        for case, request, responders, extensions in DECLARED:
            data = model(responders, extensions, request)
            with self.subTest(request=case), mimic('scapy'), silent():
                made = proto._make_tls_extensions([Extension(type=5, data=data)], msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(made.hex(), _ext(5, b'\x01' + request).hex())
                ext, = proto._read_tls_extensions(made, msg_type=CH)  # pylint: disable=protected-access
                self.assertEqual(ext.data, data)

    def test_ocsp_multi_is_refused(self) -> None:
        """``_StatusReqField`` has a class for ``ocsp`` alone."""
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('scapy'), self.assertRaisesRegex(ProtocolError, 'no request structure for status type 2'):
            _proto()._make_tls_extensions([(5, {'status_type': 2})], msg_type=CH)  # pylint: disable=protected-access


class OtherValueTests(unittest.TestCase):
    """Another value rebuilds what ``scapy`` read, quietly, but refuses a fresh construction of what
    its structure does not hold (#3234)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_rebuild_passes_and_a_construction_refuses(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        _, octets, extensions = LISTS[2]
        _, request, _, _ = DECLARED[0]
        octets_refused = 'no ResponderID structure'
        declared_refused = 'request_extensions_length disagreeing with its octets'
        for case, body, refusals in (
                ('octets', _body(octets, extensions), {None: octets_refused, 'dpkt': octets_refused}),
                ('declared', b'\x01' + request,
                 {None: declared_refused, 'dpkt': declared_refused, 'wireshark': declared_refused}),
        ):
            wire = _client_hello(_ext(5, body))
            with mimic('scapy'):
                parsed = TLS(wire, len(wire))
            for value in (None, 'dpkt', 'wireshark'):
                with self.subTest(case=case, mimic=value), mimic(value), silent():
                    self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                    if value in refusals:
                        with self.assertRaisesRegex(ProtocolError, refusals[value]):
                            TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content)
                    else:
                        built = TLS.from_fields(content_type=22, version=0x0303, content=parsed.info.content)
                        self.assertEqual(bytes(built).hex(), wire.hex())

    def test_unset_reads_such_a_request_raw(self) -> None:
        proto = _proto()
        for case, request, _, _ in DECLARED:
            body = b'\x01' + request
            for value in (None, 'dpkt', 'wireshark'):
                with self.subTest(request=case, mimic=value), mimic(value), silent():
                    ext, = proto._read_tls_extensions(_ext(5, body), msg_type=CH)  # pylint: disable=protected-access
                    self.assertEqual(ext.data, body)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyAgreementTests(unittest.TestCase):
    """pcapkit under ``scapy`` and an installed Scapy's ``TLS_Ext_CSR`` read each body alike: a
    request where Scapy reads an ``OCSPStatusRequest``, with its ``respid`` octets, its ``reqext``
    octets and its ``reqextlen``, and raw octets elsewhere."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def bodies() -> 'list[bytes]':
        """The hand-picked bodies, and requests of up to 12 random octets, their list length mostly fitting."""
        bodies = [_body(octets, extensions) for _, octets, extensions in LISTS]
        bodies += [b'\x01' + request for _, request, _, _ in DECLARED]
        bodies += [body for _, code, body in RAW if code == 5]
        rng = random.Random(3351)
        for _ in range(400):
            request = bytes(rng.randrange(256) for _ in range(rng.randrange(13)))
            if len(request) >= 2 and rng.random() < 0.75:
                request = rng.randrange(len(request) - 1).to_bytes(2, 'big') + request[2:]
            bodies.append(b'\x01' + request)
        return bodies

    def test_each_reading_is_scapys(self) -> None:
        from pcapkit.corekit.schema.declared_length import replay_declared
        from pcapkit.protocols.application.ssl.data import CertificateStatusRequest

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy.layers.tls.extensions import OCSPStatusRequest, TLS_Ext_CSR

        proto = _proto()
        for body in self.bodies():
            wire = _ext(5, body)
            scapy = TLS_Ext_CSR(wire)
            with self.subTest(body=body.hex()), mimic('scapy'):
                self.assertEqual(bytes(scapy).hex(), wire.hex())
                ext, = proto._read_tls_extensions(wire, msg_type=CH)  # pylint: disable=protected-access
                read = scapy.req[0] if len(scapy.req) == 1 and isinstance(scapy.req[0], OCSPStatusRequest) else None
                if body == b'\x01':
                    # NOTE: Scapy reads an empty ``req`` there, which holds no request.
                    self.assertEqual(scapy.req, [])
                self.assertEqual(isinstance(ext.data, CertificateStatusRequest), read is not None)
                if read is None:
                    self.assertEqual(ext.data, body)
                    continue
                request = ext.data.request
                responders = request.responder_id_list
                listed = responders if isinstance(responders, bytes) else b''.join(map(_vec, responders))
                self.assertEqual(listed.hex(), b''.join(bytes(item) for item in read.respid).hex())
                self.assertEqual(request.request_extensions.hex(), bytes(read.reqext).hex())
                declared = replay_declared(request)
                self.assertEqual(declared is not None, read.reqextlen != len(request.request_extensions))
                if declared is not None:
                    self.assertEqual(declared.hex(), read.original.hex())
                self.assertEqual(proto._make_tls_extensions([ext], msg_type=CH).hex(), wire.hex())  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
