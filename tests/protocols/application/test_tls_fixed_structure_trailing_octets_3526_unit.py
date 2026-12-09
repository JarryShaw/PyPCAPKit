# -*- coding: utf-8 -*-
"""A TLS extension whose structure is fixed-width fields alone, holding octets after them, warns on a
parse and is refused on a construction, unset and under ``wireshark``.

GitHub issue #3526, widening #3518's rule from a fixed-length opaque. Trailing data in an
``extension_data`` is forbidden, and a receiver aborts the handshake on it with ``decode_error``
(RFC 9846 sections 4.3 and 6.2). Each structure here is fixed-width fields alone: a ``ServerHello``'s
or ``HelloRetryRequest``'s ``selected_version`` (RFC 9846 section 4.3.1), a ``HelloRetryRequest``'s
``selected_group`` (section 4.3.8), a ``NewSessionTicket``'s ``max_early_data_size`` (section
4.3.10), a ``ServerHello``'s ``selected_identity`` (section 4.3.11) and a ``record_size_limit``
(RFC 8449 section 4). A body of 1 or 3 octets more is kept as its octets.

Unset, each warns on a parse, rebuilds byte-exactly, and is refused on a construction, where the
structure is read in the message. tshark 5.0.0 reads the field and ``ssl_end_vector`` flags the rest,
"1 trailing byte was unprocessed" or "3 trailing bytes were unprocessed", in TLS and DTLS, last in
its list or not, so ``wireshark`` is as unset (#3316), in every message
``ssl_dissect_hnd_extension`` reads the type in: a ``record_size_limit`` in a ``Certificate``,
``CertificateRequest``, ``HelloRetryRequest`` or ``NewSessionTicket`` too, where unset reports the
placement alone (#3528). Scapy 2.8.0's class reads the field and keeps the octets after it as its ``Raw`` payload,
silently, and ``dpkt`` keeps a hello's bodies raw and reads no other message's extensions, so both
read and build each silently. A DTLS record under ``dpkt`` or ``scapy`` reads as unset. Where Scapy
is installed, it reads each case as the mimic does, on the release CI pins alone (#3404).

Every case is read by the extension-list reader with its message, as the #3509 module does, and
each hello's as a TLS and a DTLS record too. Every octet string is built here.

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

#: Handshake message codes (RFC 9846 section 4), a ``HelloRetryRequest``'s the one pcapkit reads
#: its extensions by.
CH, SH, NST, HRR, EE, CT, CR = 1, 2, 4, 6, 8, 11, 13
#: ``random`` of a ``HelloRetryRequest`` (RFC 9846 section 4.2.3).
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')
#: The tables a structure is read by: unset's (``'rfc'``), ``wireshark``'s and ``scapy``'s.
ALL = frozenset({'rfc', 'wireshark', 'scapy'})
MIMICKED = frozenset({'wireshark', 'scapy'})
#: Each structure: the type, its field's octets, the field's name, and each message it is read in,
#: with the tables reading it there.
LAYOUTS = {
    'early_data': (42, (0x4000).to_bytes(4, 'big'), 'max_early_data_size', {NST: ALL}),
    'key_share': (51, b'\x00\x1d', 'selected_group', {HRR: ALL}),
    'pre_shared_key': (41, b'\x00\x00', 'selected_identity', {SH: ALL, HRR: frozenset({'scapy'})}),
    'record_size_limit': (28, b'\x40\x00', 'record_size_limit', {
        CH: ALL, SH: ALL, EE: ALL, CT: MIMICKED, CR: MIMICKED, HRR: MIMICKED, NST: MIMICKED}),
    'supported_versions': (43, b'\x03\x04', 'selected_version', {SH: ALL, HRR: ALL}),
}
#: The messages the ``TLS 1.3`` column of the IANA ExtensionType registry lists for each type (RFC 9846
#: section 4.3), each other TLS 1.3 message's placement of which #3528 reports.
LISTED = {'early_data': {CH, EE, NST}, 'key_share': {CH, SH, HRR}, 'pre_shared_key': {CH, SH},
          'record_size_limit': {CH, EE}, 'supported_versions': {CH, SH, HRR}}
#: Each message's name, as the #3528 report has it.
NAMES = {SH: 'server_hello', NST: 'new_session_ticket', HRR: 'hello_retry_request', CT: 'certificate',
         CR: 'certificate_request'}
#: How many octets follow the field.
EXTRAS = (1, 3)
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def vec(data: bytes, width: int = 2) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body)


#: An empty GREASE extension (RFC 8701 section 2), after the one under test.
GREASE = ext(0x0A0A, b'')


def report(field: str, extra: int) -> str:
    """The report of ``extra`` octets after ``field``."""
    return f'invalid extension_data: {extra} {"octet" if extra == 1 else "octets"} after {field}'


def pattern(code: int, text: str) -> str:
    """The pattern of the report ``text`` of type ``code``."""
    return rf'\[Extension {code}\] {re.escape(text)}$'


def table(value: 'Optional[str]', *, dtls: bool) -> str:
    """The table ``value`` reads a structure by: Scapy dissects no DTLS."""
    if value == 'wireshark':
        return 'wireshark'
    return 'scapy' if value == 'scapy' and not dtls else 'rfc'


def act(value: 'Optional[str]', tables: 'frozenset[str]', *, dtls: bool) -> 'Optional[str]':
    """What ``value`` does with octets after the structure: ``'warn'``, or :data:`None`."""
    if value in ('dpkt', 'scapy') and not dtls:
        return None
    return 'warn' if table(value, dtls=dtls) in tables else None


def placement(name: str, msg: int, value: 'Optional[str]', tables: 'frozenset[str]', *, dtls: bool,
              selected: bool) -> 'Optional[str]':
    """The pattern of the #3528 report of ``name`` in ``msg`` where ``value`` reports it, else :data:`None`.

    A ``ServerHello`` is a TLS 1.3 one where it is ``selected``. tshark reads the placement silently
    where its table reads the structure, and Scapy and ``dpkt`` read it so in TLS.
    """
    if msg in LISTED[name] or msg == SH and not selected:
        return None
    if value == 'wireshark' and 'wireshark' in tables or value in ('dpkt', 'scapy') and not dtls:
        return None
    where = f'{NAMES[msg]} in {"DTLS" if dtls else "TLS"} 1.3'
    return pattern(LAYOUTS[name][0], f'invalid placement: not specified for {where}')


def _cases() -> 'Iterator[tuple[tuple[str, int, int], int, bytes, str, frozenset[str]]]':
    """Each case of :data:`CASES`."""
    for name, (code, octets, field, messages) in LAYOUTS.items():
        for msg, tables in messages.items():
            for extra in EXTRAS:
                yield (name, msg, extra), code, octets + bytes(range(1, extra + 1)), report(field, extra), tables


#: Each case: its name, message and octets after the field, the type, the body, the report, and the
#: tables reading the structure in the message.
CASES = list(_cases())


def hello(msg: int, extensions: 'tuple[bytes, ...]', *, dtls: bool) -> bytes:
    """A ``ClientHello``, ``ServerHello`` or ``HelloRetryRequest`` body (RFC 9846 sections 4.2.2 to
    4.2.4, RFC 9147 section 5.3) carrying ``extensions``."""
    version = b'\xfe\xfd' if dtls else b'\x03\x03'
    if msg == CH:
        cookie = vec(b'', 1) if dtls else b''
        return version + bytes(range(32)) + vec(b'', 1) + cookie + vec(b'\x13\x01') + vec(b'\x00', 1) \
            + vec(b''.join(extensions))
    return version + (HRR_RANDOM if msg == HRR else bytes(range(32))) + vec(b'', 1) + b'\x13\x01\x00' \
        + vec(b''.join(extensions))


def framed(msg: int, body: bytes, *, dtls: bool) -> bytes:
    """A TLS 1.2 record, or a DTLS 1.2 one of epoch 0 holding an unfragmented message (RFC 9147
    section 5.2), of a handshake message ``msg`` (``hello_retry_request`` a ``ServerHello``)."""
    code = SH if msg == HRR else msg
    if dtls:
        header = bytes([code]) + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big')
        return b'\x16\xfe\xfd' + bytes(8) + vec(header + body)
    return b'\x16\x03\x03' + vec(bytes([code]) + len(body).to_bytes(3, 'big') + body)


def hello_wire(name: str, msg: int, body: bytes, *, last: bool, dtls: bool) -> bytes:
    """A record of the hello ``msg`` carrying ``body`` as ``name``, last in its list or not, after or
    before a ``supported_versions`` selecting TLS 1.3 or DTLS 1.3 in a ``ServerHello``."""
    code = LAYOUTS[name][0]
    if msg == CH or name == 'supported_versions':
        extensions = (ext(code, body),) if last else (ext(code, body), GREASE)
    else:
        selected = ext(43, b'\xfe\xfc' if dtls else b'\x03\x04')
        extensions = (selected, ext(code, body)) if last else (ext(code, body), selected)
    return framed(msg, hello(msg, extensions, dtls=dtls), dtls=dtls)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def built(how: 'Optional[str]') -> 'Iterator[None]':
    """Read as a layer built ``how`` is: :data:`None` parsed, ``'fields'`` constructed
    (:data:`pcapkit.utilities.contextvars.constructing`)."""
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


def _proto(*, dtls: bool) -> 'Any':
    """A parsed TLS or DTLS layer, whose extension-list reader the :class:`ListReaderTests` cases call."""
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    wire = framed(CH, hello(CH, (), dtls=dtls), dtls=dtls)
    return (DTLS if dtls else TLS)(wire, len(wire))


class ListReaderTests(unittest.TestCase):
    """Each body read from its message's extension list."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_value(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for case, code, body, text, tables in CASES:
            for last in (True, False):
                octets = ext(code, body) + (b'' if last else GREASE)
                for dtls in (False, True):
                    proto = _proto(dtls=dtls)
                    read = proto._read_tls_extensions  # pylint: disable=protected-access
                    make = proto._make_tls_extensions  # pylint: disable=protected-access
                    for value in VALUES:
                        want = act(value, tables, dtls=dtls)
                        placed = placement(case[0], case[1], value, tables, dtls=dtls, selected=False)
                        with self.subTest(case=case, last=last, dtls=dtls, mimic=value, act=want), mimic(value):
                            with warned() as messages:
                                found = read(octets, msg_type=case[1])
                            self.assertEqual(found[0].data, body)
                            self.assertEqual(make(found, msg_type=case[1]), octets)
                            self.assertEqual(len(messages), (want == 'warn') + (placed is not None), messages)
                            if placed is not None:
                                self.assertRegex(messages[-1], placed)
                            if want is None and placed is None:
                                with warned() as messages, built('fields'):
                                    read(octets, msg_type=case[1])
                                self.assertEqual(messages, [])
                                continue
                            regex = placed if want is None else pattern(code, text)
                            self.assertRegex(messages[0], regex)
                            with built('fields'), self.assertRaisesRegex(ProtocolError, regex):
                                read(octets, msg_type=case[1])

    def test_the_fields_alone_are_the_control(self) -> None:
        """A body of the structure's width decodes where the table names it, and stays raw elsewhere,
        reporting a placement TLS 1.3 does not list alone."""
        for name, (code, octets, _, messages) in LAYOUTS.items():
            for msg, tables in messages.items():
                for dtls in (False, True):
                    proto = _proto(dtls=dtls)
                    for value in VALUES:
                        placed = placement(name, msg, value, tables, dtls=dtls, selected=False)
                        with self.subTest(name=name, msg=msg, dtls=dtls, mimic=value), mimic(value), \
                                warned() as reports:
                            found, = proto._read_tls_extensions(  # pylint: disable=protected-access
                                ext(code, octets), msg_type=msg)
                            self.assertEqual(isinstance(found.data, bytes), table(value, dtls=dtls) not in tables)
                        self.assertEqual(len(reports), placed is not None, reports)
                        if placed is not None:
                            self.assertRegex(reports[0], placed)


class RecordTests(unittest.TestCase):
    """Each hello's body in a TLS and a DTLS record, rebuilt from its data and its fields."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        for case, code, body, text, tables in CASES:
            if case[1] not in (CH, SH, HRR):
                continue
            for last in (True, False):
                for dtls, proto in ((False, TLS), (True, DTLS)):
                    wire = hello_wire(case[0], case[1], body, last=last, dtls=dtls)
                    for value in VALUES:
                        want = act(value, tables, dtls=dtls)
                        placed = placement(case[0], case[1], value, tables, dtls=dtls, selected=True)
                        with self.subTest(case=case, last=last, dtls=dtls, mimic=value, act=want), mimic(value):
                            with warned() as messages:
                                parsed = proto(wire, len(wire))
                            message, = parsed.info.content
                            found = next(item.data for item in message.body.extensions if int(item.type) == code)
                            self.assertEqual(found, body)
                            self.assertEqual(len(messages), (want == 'warn') + (placed is not None), messages)
                            if placed is not None:
                                self.assertRegex(messages[-1], placed)
                            with warned() as rebuilt:
                                self.assertEqual(proto.from_data(parsed.info).data, wire)
                            self.assertEqual(rebuilt, messages)
                            fields = {key: parsed.info[key] for key in keys if key in parsed.info}
                            if want is None and placed is None:
                                with reported() as logged:
                                    self.assertEqual(proto.from_fields(**fields).data, wire)
                                self.assertEqual(logged, [])
                                continue
                            regex = placed if want is None else pattern(code, text)
                            self.assertRegex(messages[0], regex)
                            with self.assertRaisesRegex(ProtocolError, regex):
                                proto.from_fields(**fields)

    def test_a_fresh_construction_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Extension, Handshake, ServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        body = b'\x03\x04\x01'
        for typed in (False, True):
            extension = Extension(type=ExtensionType.supported_versions if typed else 43, data=body)
            made = ServerHello(version=0x0303, random=bytes(range(32)), session_id=b'', cipher_suite=0x1301,
                               compression_method=0, extensions=(extension,))
            fields = {'content_type': 22, 'version': 0x0303, 'content': (
                Handshake(msg_type=HandshakeType.server_hello if typed else 2, length=0, body=made),)}
            regex = pattern(43, report('selected_version', 1))
            for value in (None, 'wireshark'):
                with self.subTest(typed=typed, mimic=value), mimic(value), self.assertRaisesRegex(ProtocolError, regex):
                    TLS.from_fields(**fields)
            for value in ('dpkt', 'scapy'):
                with self.subTest(typed=typed, mimic=value), mimic(value), reported() as messages:
                    wire = TLS.from_fields(**fields).data
                    self.assertEqual(wire, hello_wire('supported_versions', SH, body, last=True, dtls=False))
                self.assertEqual(messages, [])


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
        """The class reads the field and keeps the octets after it as its ``Raw`` payload, in a
        session whose ``ClientHello`` offers TLS 1.3, which Scapy reads a ``HelloRetryRequest`` and a
        TLS 1.3 message in."""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession
        from scapy.packet import Raw

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')])
        start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        der = x509.CertificateBuilder(issuer_name=name, subject_name=name, public_key=key.public_key(),
                                      serial_number=1, not_valid_before=start,
                                      not_valid_after=start + datetime.timedelta(days=1)).sign(
                                          key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        bodies = {EE: lambda block: block, CR: lambda block: vec(b'', 1) + block,
                  CT: lambda block: vec(b'', 1) + vec(vec(der, 3) + block, 3),
                  NST: lambda block: bytes(8) + vec(b'', 1) + vec(b'tk') + block}
        offer = framed(CH, hello(CH, (ext(43, vec(b'\x03\x04', 1)),), dtls=False), dtls=False)
        for case, code, body, _, tables in CASES:
            if 'scapy' not in tables:
                continue
            for last in (True, False):
                if case[1] in bodies:
                    block = vec(ext(code, body) + (b'' if last else GREASE))
                    wire = framed(case[1], bodies[case[1]](block), dtls=False)
                else:
                    wire = hello_wire(case[0], case[1], body, last=last, dtls=False)
                session = TLS(offer, tls_session=tlsSession()).tls_session
                with self.subTest(case=case, last=last):
                    message, = TLS(wire, tls_session=session).msg
                    self.assertNotIsInstance(message, Raw)
                    found, = (item for item in (message.certs[0] if case[1] == CT else message).ext
                              if item.type == code)
                    self.assertIsInstance(found.payload, Raw)
                    self.assertEqual(found.payload.load, body[-case[2]:])
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
