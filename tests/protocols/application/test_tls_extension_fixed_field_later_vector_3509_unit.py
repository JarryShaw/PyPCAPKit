# -*- coding: utf-8 -*-
"""A TLS extension body too short for a one-octet fixed field or a ``NewSessionTicket``'s
``early_data``, or whose later vector's length disagrees with it, warns on a parse and is refused on
a construction, unset and under ``wireshark``.

GitHub issue #3509, extending #3490. An empty body is too short for the one-octet ``status_type`` a
``ClientHello``'s ``CertificateStatusRequest`` opens with (RFC 6066 section 8), and so for the one a
``Certificate``'s ``CertificateStatus`` opens with (RFC 9846 section 4.4.2.1), and for the ``type``
of an ``ECHClientHello`` (RFC 9849 section 5); a ``NewSessionTicket``'s ``early_data`` of under 4
octets for its ``max_early_data_size`` (RFC 9846 section 4.3.10). The ``binders`` after
``OfferedPsks``'s ``identities`` (RFC 9846 section 4.3.11) is a vector whose length the body cuts,
runs past, or leaves octets after (RFC 9846 section 3.4). Each is kept as its octets.

Unset, each warns on a parse, rebuilds byte-exactly, and is refused on a construction. ``dpkt``
reads and builds each silently, as ``parse_extensions`` keeps every body raw, ``TLSCertificate``
reads no extensions and ``TLSUnknownHandshake`` reads a ``NewSessionTicket``. Wireshark 5.0.0's
``epan/dissectors/packet-tls-utils.c``, confirmed with tshark 5.0.0:

* ``ssl_dissect_hnd_hello_ext_status_request``, ``tls_dissect_hnd_certificate_status`` and
  ``ssl_dissect_hnd_hello_ext_early_data`` read the field past the body, flagged as "Dissector
  processed too much data", or "Vector offset is past buffer end offset" where the octet read is
  ``ocsp`` (1) or ``ocsp_multi`` (2), where an extension follows, and throwing, ``Malformed
  Packet``, where the extension ends its list, which is refused there alone (#3296);
* ``ssl_dissect_hnd_hello_ext_ech`` reads a ``type`` past the body too, and an ``outer`` one's
  ``enc`` and ``payload`` by their lengths alone, so it throws where those run past the hello,
  which is refused, as before a ``supported_versions`` or a 5-octet ``padding``, and flags it
  elsewhere, as before ``renegotiation_info`` or a 6-octet ``padding``;
* ``ssl_dissect_hnd_hello_ext_pre_shared_key`` reads ``binders`` through ``ssl_add_vector``, which
  flags a length the body cuts or runs past, "No more room for vector of length 2" or "Vector length
  N is too large, truncating it to M", and ``ssl_end_vector`` the octets after it, "1 trailing byte
  was unprocessed", so ``wireshark`` is as unset (#3316).

Scapy 2.8.0 reads an empty ``status_request`` as ``TLS_Ext_CSR``, in either message, and an empty
``encrypted_client_hello`` as ``TLS_Ext_Unknown``, silently, and ``scapy`` reads them so. Its
``TLS_Ext_PreSharedKey_CH`` reads ``binders`` by what of its length the body holds, keeping the
octets after it as a payload, silently, but for a ``binders`` length cut, which #3442 has refused.
``TLS_Ext_EarlyDataIndicationTicket``'s ``MayEnd`` length ends an empty body, and its ``IntField``
fails on 1 to 3 octets (``scapy/fields.py``), so ``TLS13NewSessionTicket`` is ``Raw`` and ``scapy``
refuses them. A DTLS record under ``dpkt`` or ``scapy`` reads as unset, as neither dissects DTLS.
Where Scapy is installed, it reads each case as the mimic does, on the release CI pins alone (#3404).

A record keeps a ``NewSessionTicket``'s and a ``Certificate``'s body undecoded (#2437), so their
cases call the extension-list reader with the message, as the #3254 module does. Every octet
string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import logging
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site, pure Python.
__tier__ = 'LATEST'

HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Handshake message codes of a ``NewSessionTicket`` and a ``Certificate`` (RFC 9846 section 4).
NST, CT = 4, 11


def vec(data: bytes, width: int = 2) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body)


def handshake(msg_type: int, body: bytes) -> bytes:
    """A handshake message of ``msg_type``."""
    return bytes([msg_type]) + len(body).to_bytes(3, 'big') + body


def tls_record(*messages: bytes) -> bytes:
    """A TLS 1.2 ``handshake`` record of ``messages``."""
    return b'\x16\x03\x03' + vec(b''.join(messages))


def client_hello(*extensions: bytes) -> bytes:
    """A ``ClientHello`` offering TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.2), carrying
    ``extensions``."""
    return handshake(1, b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                     + vec(b''.join(extensions)))


#: A ``supported_versions`` offering TLS 1.3 (RFC 9846 section 4.3.1), a ``padding`` of two
#: octets (RFC 7685 section 3), and an initial ``renegotiation_info`` (RFC 5746 section 3.2).
OFFER = ext(43, vec(b'\x03\x04', 1))
PADDING = ext(21, b'\x00\x00')
RENEGOTIATION = ext(65281, vec(b'', 1))
#: A record after the one under test, an empty ``EncryptedExtensions``.
LATER = tls_record(handshake(8, vec(b'')))


def carrying(extension: bytes, *, last: bool) -> bytes:
    """A record of a ``ClientHello`` carrying ``extension``, last in its list or first."""
    return tls_record(client_hello(OFFER, extension) if last else client_hello(extension, OFFER, PADDING))


#: An ``OfferedPsks`` of one identity and one binder (RFC 9846 section 4.3.11), and its identities.
IDENTITIES = vec(vec(b'id') + bytes(4))
OFFERED = IDENTITIES + vec(vec(bytes(32), 1))
#: An ``outer`` ``ECHClientHello`` (RFC 9849 section 5): HKDF-SHA256 and AES-128-GCM, an X25519
#: ``enc`` and a 16-octet payload; and an ``inner`` one.
ECH_OUTER = b'\x00\x00\x01\x00\x01\x07' + vec(bytes(32)) + vec(bytes(16))
ECH_INNER = b'\x01'
#: A ``max_early_data_size`` of 16384 (RFC 9846 section 4.3.10).
MAX_EARLY = (0x4000).to_bytes(4, 'big')

#: Each body under test in a ``ClientHello``, by case: the type, the body, the report, what
#: ``wireshark`` does (``'warn'``, ``'refuse'``, or ``'last'``, refusing where it ends its list),
#: and what ``scapy`` does (:data:`None`, reading it silently, ``'refuse'``, or ``'empty'``,
#: reading it as an empty structure).
HELLOS = {
    'empty status_request': (5, b'', 'invalid status_type: shorter than 1 octet', 'last', 'empty'),
    'empty encrypted_client_hello': (65037, b'', 'invalid type: shorter than 1 octet', 'refuse', None),
    'binders past the body': (41, IDENTITIES + b'\x00\x22' + vec(bytes(32), 1),
                              'invalid binders: length 34 runs past the 33 octets left', 'warn', None),
    'an octet after binders': (41, OFFERED + b'\x00', 'invalid extension_data: 1 octet after binders', 'warn',
                               None),
    'half a binders length': (41, IDENTITIES + b'\x00', 'invalid binders: length cut', 'warn', 'refuse'),
    'no binders': (41, IDENTITIES, 'invalid binders: length cut', 'warn', 'refuse'),
    'binders after an over-long identities': (41, b'\x00\x0a' + OFFERED[2:],
                                              'invalid binders: length 8192 runs past the 31 octets left', 'warn',
                                              None),
}

#: An empty ``encrypted_client_hello`` before each extension, by case, and what ``wireshark`` does,
#: as ``ssl_dissect_hnd_hello_ext_ech`` reads an ``ECHClientHello`` from it.
FOLLOWERS = {
    'renegotiation_info': (RENEGOTIATION, 'warn'),
    'a 6-octet padding': (ext(21, bytes(6)), 'warn'),
    'a 5-octet padding': (ext(21, bytes(5)), 'refuse'),
    'an empty padding': (ext(21, b''), 'refuse'),
    'an inner encrypted_client_hello': (ext(65037, ECH_INNER), 'warn'),
}


def _cases() -> 'Iterator[tuple[tuple[str, bool], int, bytes, bytes, str, dict[Optional[str], Optional[str]]]]':
    """Each case of :data:`CASES`."""
    for name, (code, body, report, wireshark, scapy) in HELLOS.items():
        for last in (True, False):
            acts = {None: 'warn', 'wireshark': 'refuse' if wireshark == 'refuse' or (wireshark == 'last' and last)
                    else 'warn', 'dpkt': None, 'scapy': scapy}
            yield (name, last), code, body, carrying(ext(code, body), last=last), report, acts
    for name, (follower, wireshark) in FOLLOWERS.items():
        wire = tls_record(client_hello(ext(65037, b''), follower))
        acts = {None: 'warn', 'wireshark': wireshark, 'dpkt': None, 'scapy': None}
        yield (f'empty encrypted_client_hello before {name}', False), 65037, b'', wire, \
            'invalid type: shorter than 1 octet', acts


#: Each case: its name and whether it ends its list, the type, the body, its record, the report,
#: and what each value does: ``'warn'``, ``'refuse'``, ``'empty'``, or :data:`None`.
CASES = list(_cases())

#: A TCP segment from port 50000 to 443 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


def dtls_record(tls: bytes) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying the ``ClientHello`` of the TLS record ``tls``, with an
    empty cookie (RFC 6347 section 4.2.1)."""
    message = tls[5:]
    fields = b'\xfe\xfd' + message[6:]
    fields = fields[:35] + vec(b'', 1) + fields[35:]
    header = b'\x01' + len(fields).to_bytes(3, 'big') + bytes(5) + len(fields).to_bytes(3, 'big')
    return b'\x16\xfe\xfd' + bytes(8) + vec(header + fields)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def built(how: 'Optional[str]') -> 'Iterator[None]':
    """Read as a layer built ``how`` is: :data:`None` parsed, ``'data'`` rebuilt, ``'fields'``
    constructed (:data:`pcapkit.utilities.contextvars.constructing`)."""
    from pcapkit.utilities.contextvars import constructing

    token = constructing.set(how)
    try:
        yield
    finally:
        constructing.reset(token)


@contextlib.contextmanager
def warned() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        return {key: info[key] for key in keys if key in info}

    @staticmethod
    def data(info: 'Any', code: int) -> 'Any':
        """The body of the first extension of type ``code`` the message ``info`` holds carries."""
        message, = info.content
        return next(extension.data for extension in message.body.extensions if int(extension.type) == code)

    def check(self, proto: 'Any', wire: bytes, code: int, body: bytes, pattern: str, act: 'Optional[str]') -> None:
        """``wire`` reads as ``proto`` keeping ``body``, as ``act`` has it."""
        from pcapkit.protocols.application.ssl.data import Empty
        from pcapkit.utilities.exceptions import ProtocolError

        if act == 'refuse':
            with warned() as messages, self.assertRaisesRegex(ProtocolError, pattern):
                proto(wire, len(wire))
            self.assertEqual(messages, [])
            with mimic(None), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = proto(wire, len(wire))
            with warned() as messages:
                self.assertEqual(proto.from_data(parsed.info).data, wire)
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], pattern)
            with self.assertRaisesRegex(ProtocolError, pattern):
                proto.from_fields(**self.fields(parsed.info))
            return
        with warned() as messages:
            parsed = proto(wire, len(wire))
        self.assertEqual(self.data(parsed.info, code), Empty() if act == 'empty' else body)
        self.assertEqual(len(messages), act == 'warn', messages)
        with warned() as rebuilt:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
        self.assertEqual(rebuilt, messages)
        if act == 'warn':
            self.assertRegex(messages[0], pattern)
            with self.assertRaisesRegex(ProtocolError, pattern):
                proto.from_fields(**self.fields(parsed.info))
        else:
            with reported() as logged:
                self.assertEqual(proto.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(logged, [])


def pattern(code: int, report: str) -> str:
    """The pattern of the report of type ``code``."""
    return rf'\[Extension {code}\] {re.escape(report)}$'


class TlsTests(_Case):
    """Each body in a TLS record, under each value."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, code, body, wire, report, acts in CASES:
            for value, act in acts.items():
                with self.subTest(case=case, mimic=value, act=act), mimic(value):
                    self.check(TLS, wire, code, body, pattern(code, report), act)

    def test_a_refused_record_after_a_tcp_header_reads_as_raw_from_it_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for case, code, _, wire, report, acts in CASES:
            for value, act in acts.items():
                if act != 'refuse':
                    continue
                segment = TCP_HEADER + LATER + wire + LATER
                with self.subTest(case=case, mimic=value), mimic(value), reported() as messages:
                    parsed = TCP(segment, len(segment))
                    self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2:Raw')
                    self.assertIsInstance(parsed.payload.payload, Raw)
                    self.assertEqual(parsed.payload.payload.data, wire + LATER)
                    self.assertRegex(parsed.payload.payload.info.error, pattern(code, report))
                    self.assertEqual(TCP.from_data(parsed.info).data, segment)
                self.assertEqual(messages, [])

    def test_a_fresh_construction_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ClientHello, Extension, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for name in ('empty status_request', 'empty encrypted_client_hello', 'binders past the body',
                     'an octet after binders'):
            code, body, report, *_ = HELLOS[name]
            for typed in (False, True):
                extension = Extension(type=ExtensionType(code) if typed else code, data=body)
                made = ClientHello(version=0x0303, random=bytes(range(32)), session_id=b'', cookie=None,
                                   cipher_suites=(0x1301,), compression_methods=(0,), extensions=(extension,))
                fields = {'content_type': 22, 'version': 0x0303, 'content': (
                    Handshake(msg_type=HandshakeType.client_hello if typed else 1, length=0, body=made),)}
                for value in (None, 'wireshark'):
                    with self.subTest(case=name, typed=typed, mimic=value), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, pattern(code, report)):
                        TLS.from_fields(**fields)
                with self.subTest(case=name, typed=typed, mimic='dpkt'), mimic('dpkt'), reported() as messages:
                    wire = TLS.from_fields(**fields).data
                    self.assertEqual(self.data(TLS(wire, len(wire)).info, code), body)
                self.assertEqual(messages, [])

    def test_a_well_formed_body_is_the_control(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        bodies = {
            'an ocsp status_request': ext(5, b'\x01' + vec(b'') + vec(b'')),
            'an outer encrypted_client_hello': ext(65037, ECH_OUTER),
            'an inner encrypted_client_hello': ext(65037, ECH_INNER),
            'a pre_shared_key': ext(41, OFFERED),
        }
        for name, extension in bodies.items():
            for last in (True, False):
                wire = carrying(extension, last=last)
                for value in (None, 'wireshark', 'dpkt', 'scapy'):
                    with self.subTest(case=name, last=last, mimic=value), mimic(value), reported() as messages:
                        parsed = TLS(wire, len(wire))
                        self.assertEqual(TLS.from_data(parsed.info).data, wire)
                        self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                    self.assertEqual(messages, [])


class DtlsTests(_Case):
    """A DTLS record reads as unset under ``dpkt`` and ``scapy``, and as ``wireshark`` has it there."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for case, code, body, wire, report, acts in CASES:
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                act = acts[value if value == 'wireshark' else None]
                with self.subTest(case=case, mimic=value, act=act), mimic(value):
                    self.check(DTLS, dtls_record(wire), code, body, pattern(code, report), act)


def _proto(*, dtls: bool) -> 'Any':
    """A parsed TLS or DTLS layer, whose extension-list reader the :class:`ListReaderTests` cases call."""
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    wire = dtls_record(tls_record(client_hello())) if dtls else LATER
    return (DTLS if dtls else TLS)(wire, len(wire))


#: A ``SignedCertificateTimestampList`` of one two-octet ``SerializedSCT`` (RFC 6962 section 3.3).
SCT = ext(18, vec(vec(b'\x01\x02')))


def _read_cases() -> 'Iterator[tuple[str, int, int, bytes, bytes, str]]':
    """Each case of :data:`READ_CASES`."""
    for size in range(4):
        yield f'{size}-octet early_data', NST, 42, MAX_EARLY[4 - size:], RENEGOTIATION, \
            'invalid max_early_data_size: shorter than 4 octets'
    # NOTE: the rule reaches a CertificateEntry's, which RFC 9846 section 4.4.2.1 holds a CertificateStatus.
    yield 'empty status_request', CT, 5, b'', SCT, 'invalid status_type: shorter than 1 octet'


#: Each body the extension-list reader is called with, as a record keeps the message undecoded
#: (#2437): its name, the message, the type, the body, an extension after it, and the report.
READ_CASES = list(_read_cases())


class ListReaderTests(unittest.TestCase):
    """A ``NewSessionTicket``'s ``early_data`` of under 4 octets, and a ``Certificate``'s empty
    ``status_request``, read from their extension lists."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def act(value: 'Optional[str]', msg_type: int, body: bytes, last: bool, *, dtls: bool) -> 'Optional[str]':
        """What ``value`` does with ``body``: ``'warn'``, ``'refuse'``, ``'empty'``, or :data:`None`."""
        if value in ('dpkt', 'scapy') and dtls:
            value = None
        if value is None:
            return 'warn'
        if value == 'wireshark':
            # NOTE: is_tls13 fails in a DTLS session, so Wireshark reads nothing of its Certificate's (#3254).
            return 'empty' if dtls and msg_type == CT else 'refuse' if last else 'warn'
        if value == 'scapy':
            return 'empty' if msg_type == CT else 'refuse' if body else None
        return None

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.ssl.data import Empty
        from pcapkit.utilities.exceptions import ProtocolError

        for name, msg_type, code, body, follower, report in READ_CASES:
            for last in (True, False):
                octets = ext(code, body) + (b'' if last else follower)
                for dtls in (False, True):
                    proto = _proto(dtls=dtls)
                    read = proto._read_tls_extensions  # pylint: disable=protected-access
                    make = proto._make_tls_extensions  # pylint: disable=protected-access
                    for value in (None, 'wireshark', 'dpkt', 'scapy'):
                        act = self.act(value, msg_type, body, last, dtls=dtls)
                        with self.subTest(case=name, last=last, dtls=dtls, mimic=value, act=act), mimic(value):
                            if act == 'refuse':
                                with warned() as messages, self.assertRaisesRegex(ProtocolError, pattern(code, report)):
                                    read(octets, msg_type=msg_type)
                                self.assertEqual(messages, [])
                            with warned() as messages, built('data' if act == 'refuse' else None):
                                found = read(octets, msg_type=msg_type)
                            self.assertEqual(found[0].data, Empty() if act == 'empty' else body)
                            self.assertEqual(make(found, msg_type=msg_type), octets)
                            self.assertEqual(len(messages), act in ('warn', 'refuse'), messages)
                            if act in (None, 'empty'):
                                with warned() as messages, built('fields'):
                                    read(octets, msg_type=msg_type)
                                self.assertEqual(messages, [])
                                continue
                            self.assertRegex(messages[0], pattern(code, report))
                            with built('fields'), self.assertRaisesRegex(ProtocolError, pattern(code, report)):
                                read(octets, msg_type=msg_type)

    def test_a_whole_field_is_the_control(self) -> None:
        from pcapkit.protocols.application.ssl.data import EarlyDataNewSessionTicket

        proto = _proto(dtls=False)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), warned() as messages:
                found, = proto._read_tls_extensions(  # pylint: disable=protected-access
                    ext(42, MAX_EARLY), msg_type=NST)
                self.assertEqual(found.data, EarlyDataNewSessionTicket(max_early_data_size=0x4000))
            self.assertEqual(messages, [])


class VectorTests(unittest.TestCase):
    """The vectors each structure's fixed fields lead to, in turn, whose lengths the body must hold."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_structure(self) -> None:
        from pcapkit.protocols.application.ssl import protocol, schema

        expected = {
            schema.OfferedPsks: (('identities', 0, 2, False), ('binders', 0, 2, True)),
            schema.KeyShareServerHello: (('key_exchange', 2, 2, True),),
            schema.EarlyDataNewSessionTicket: (),
            schema.ECHClientHello: (),
            schema.CertificateStatusRequest: (),
        }
        for layout, vectors in expected.items():
            with self.subTest(layout=layout.__name__):
                self.assertEqual(protocol._vectors(layout), vectors)  # pylint: disable=protected-access

    def test_fixed_fields_between_vectors(self) -> None:
        """A fixed field after a vector parts it from the next one's length, and one after the
        last vector keeps it from ending the structure."""
        from pcapkit.corekit.fields.misc import ConditionalField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field, UInt32Field
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.protocols.application.ssl import protocol
        from pcapkit.protocols.schema import Schema, schema_final

        @schema_final
        class Parted(Schema):
            """Two vectors, a fixed field between them, and one after."""

            first_length: 'int' = UInt16Field()
            first: 'bytes' = BytesField(length=lambda pkt: pkt['first_length'])
            age: 'int' = UInt32Field()
            second_length: 'int' = UInt8Field()
            second: 'bytes' = BytesField(length=lambda pkt: pkt['second_length'])
            tail: 'int' = UInt8Field()

        @schema_final
        class Stopped(Schema):
            """A vector, then a conditional field before another."""

            first_length: 'int' = UInt16Field()
            first: 'bytes' = BytesField(length=lambda pkt: pkt['first_length'])
            flag: 'int' = ConditionalField(UInt8Field(), lambda pkt: pkt['first_length'] > 0)
            second_length: 'int' = UInt8Field()
            second: 'bytes' = BytesField(length=lambda pkt: pkt['second_length'])

        vectors = protocol._vectors  # pylint: disable=protected-access
        self.assertEqual(vectors(Parted), (('first', 0, 2, False), ('second', 4, 1, False)))
        self.assertEqual(vectors(Stopped), (('first', 0, 2, False),))

    def test_a_vector_after_a_fixed_field_and_another(self) -> None:
        """A body cuts, runs past or leaves octets after the second vector of :class:`Parted`'s
        shape, checked from where the first one ends."""
        from pcapkit.protocols.application.ssl import protocol

        vectors = (('first', 0, 2, False), ('second', 4, 1, True))
        cases = {
            vec(b'ab') + bytes(4): 'invalid second: length cut',
            vec(b'ab') + bytes(4) + b'\x03xy': 'invalid second: length 3 runs past the 2 octets left',
            vec(b'ab') + bytes(4) + b'\x02x': 'invalid second: length 2 runs past the 1 octet left',
            vec(b'ab') + bytes(4) + b'\x01': 'invalid second: length 1 runs past the 0 octets left',
            vec(b'ab') + bytes(4) + b'\x01xy': 'invalid extension_data: 1 octet after second',
            vec(b'ab') + bytes(4) + b'\x02xy': None,
        }
        for body, report in cases.items():
            with self.subTest(body=body.hex()), \
                    mock.patch.object(protocol, '_vectors', return_value=vectors), \
                    mock.patch.object(protocol, '_leading_field', return_value=('first_length', 2, 'first')):
                found = [message for message, *_ in protocol._short_rules(  # pylint: disable=protected-access
                    41, 1, body, dtls=False, after=b'')]
                self.assertEqual(found, [] if report is None else [report])


class _Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads each case as the mimic does, and logs nothing of it."""

    def setUp(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.layers.tls import record  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)
        self.handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(self.handler)
        self.addCleanup(logger.removeHandler, self.handler)
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.DEBUG)

    def test_each_case_reads_as_the_mimic_does(self) -> None:
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        for case, _, _, wire, _, acts in CASES:
            with self.subTest(case=case):
                self.assertEqual([isinstance(message, Raw) for message in TLS(wire).msg], [acts['scapy'] == 'refuse'])
        self.assertEqual(self.handler.records, [])

    def test_a_new_session_ticket_reads_as_the_mimic_does(self) -> None:
        """In a session whose ``ClientHello`` offers TLS 1.3, which Scapy then reads it in."""
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession
        from scapy.packet import Raw

        offer = tls_record(client_hello(OFFER))
        for size in range(5):
            body = MAX_EARLY[4 - size:]
            for last in (True, False):
                ticket = handshake(NST, (7200).to_bytes(4, 'big') + bytes(4) + vec(b'\x00', 1) + vec(b'tick')
                                   + vec(ext(42, body) + (b'' if last else RENEGOTIATION)))
                session = TLS(offer, tls_session=tlsSession()).tls_session
                with self.subTest(size=size, last=last):
                    messages = TLS(tls_record(ticket), tls_session=session).msg
                    self.assertEqual([isinstance(message, Raw) for message in messages], [0 < size < 4])
        self.assertEqual(self.handler.records, [])

    def test_a_certificate_reads_as_the_mimic_does(self) -> None:
        """``TLS_Ext_CSR``'s ``MayEnd`` length ends an empty ``status_request``, which ``scapy`` reads
        as empty, in a session whose ``ClientHello`` offers TLS 1.3."""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from scapy.layers.tls.extensions import TLS_Ext_CSR
        from scapy.layers.tls.handshake import TLS13Certificate
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')])
        start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        cert = x509.CertificateBuilder(issuer_name=name, subject_name=name, public_key=key.public_key(),
                                       serial_number=1, not_valid_before=start,
                                       not_valid_after=start + datetime.timedelta(days=1)).sign(key, hashes.SHA256())
        der = cert.public_bytes(serialization.Encoding.DER)
        offer = tls_record(client_hello(OFFER))
        for last in (True, False):
            entry = vec(der, 3) + vec(ext(5, b'') + (b'' if last else SCT))
            session = TLS(offer, tls_session=tlsSession()).tls_session
            with self.subTest(last=last):
                message, = TLS(tls_record(handshake(CT, vec(b'', 1) + vec(entry, 3))), tls_session=session).msg
                self.assertIsInstance(message, TLS13Certificate)
                first = message.certs[0].ext[0]
                self.assertIsInstance(first, TLS_Ext_CSR)
                self.assertEqual(first.fields, {'type': 5, 'len': 0})
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
