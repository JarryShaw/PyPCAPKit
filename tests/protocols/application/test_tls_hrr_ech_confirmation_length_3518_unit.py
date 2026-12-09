# -*- coding: utf-8 -*-
"""A ``HelloRetryRequest``'s ``encrypted_client_hello`` of other than 8 octets warns on a parse and is
refused on a construction, unset and under ``wireshark``.

GitHub issue #3518, extending #3509. RFC 9849 section 5 gives the extension in a
``HelloRetryRequest`` the structure ``ECHHelloRetryRequest``, ``opaque confirmation[8]``, and section
6.1.4 has a client abort the handshake with ``decode_error`` on one of any other length. A body of 0
to 7 octets is too short for the ``confirmation``, and one of 9 or more holds octets after it. Each
is kept as its octets.

Unset, each warns on a parse, rebuilds byte-exactly, and is refused on a construction. ``dpkt`` reads
and builds each silently, as ``TLSServerHello`` keeps every ``extension_data`` raw. Wireshark 5.0.0's
``ssl_dissect_hnd_hello_ext_ech`` (``epan/dissectors/packet-tls-utils.c``) reads the
``confirmation`` as 8 octets whatever the body holds, confirmed with tshark 5.0.0: where they run
past the hello it throws, ``Malformed Packet``, which is refused (#3296), as for a body ending its
list, or of 0 or 1 octets before a ``supported_versions``; otherwise ``ssl_end_vector`` flags
"Dissector processed too much data (N bytes)", and the octets after a longer body's ``confirmation``
"N trailing bytes were unprocessed", so ``wireshark`` is as unset (#3316). Scapy 2.8.0 has no class
for the type and reads each as ``TLS_Ext_Unknown``, silently, and ``scapy`` keeps the octets so. A
DTLS record under ``dpkt`` or ``scapy`` reads as unset, as neither dissects DTLS. Where Scapy is
installed, it reads each case as the mimic does, on the release CI pins alone (#3404). Every octet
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

#: ``encrypted_client_hello`` (RFC 9849 section 11.1).
ECH = 0xFE0D
#: ``random`` of a ``HelloRetryRequest`` (RFC 9846 section 4.2.3).
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')
#: Length of an ``ECHHelloRetryRequest``'s ``confirmation`` (RFC 9849 section 5).
CONFIRMATION = 8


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


def retry_request(*extensions: bytes, version: bytes = b'\x03\x03') -> bytes:
    """A ``HelloRetryRequest`` body (RFC 9846 section 4.2.4) selecting TLS_AES_128_GCM_SHA256 and
    carrying ``extensions``."""
    return version + HRR_RANDOM + vec(b'', 1) + b'\x13\x01' + b'\x00' + vec(b''.join(extensions))


#: A ``supported_versions`` selecting TLS 1.3 and DTLS 1.3 (RFC 9846 section 4.3.1, RFC 9147
#: section 5.3).
SELECTED = ext(43, b'\x03\x04')
SELECTED_DTLS = ext(43, b'\xfe\xfc')
#: A record after the one under test, an empty ``EncryptedExtensions``.
LATER = tls_record(handshake(8, vec(b'')))


def carrying(body: bytes, *, last: bool, dtls: bool = False) -> bytes:
    """A ``HelloRetryRequest`` body whose ``encrypted_client_hello`` is ``body``, last in its list or
    before its ``supported_versions``."""
    selected = SELECTED_DTLS if dtls else SELECTED
    extensions = (selected, ext(ECH, body)) if last else (ext(ECH, body), selected)
    return retry_request(*extensions, version=b'\xfe\xfd' if dtls else b'\x03\x03')


def tls_wire(body: bytes, *, last: bool) -> bytes:
    """A TLS record of a ``HelloRetryRequest`` carrying ``body``."""
    return tls_record(handshake(2, carrying(body, last=last)))


def dtls_wire(body: bytes, *, last: bool) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying a DTLS 1.3 ``HelloRetryRequest`` with ``body``, unfragmented
    (RFC 9147 section 5.2)."""
    hello = carrying(body, last=last, dtls=True)
    header = b'\x02' + len(hello).to_bytes(3, 'big') + bytes(5) + len(hello).to_bytes(3, 'big')
    return b'\x16\xfe\xfd' + bytes(8) + vec(header + hello)


def report(size: int) -> str:
    """The report of a body of ``size`` octets."""
    if size < CONFIRMATION:
        return 'invalid confirmation: shorter than 8 octets'
    left = size - CONFIRMATION
    return f'invalid extension_data: {left} {"octet" if left == 1 else "octets"} after confirmation'


#: The sizes under test: each short of the ``confirmation``, and some past it.
SIZES = (*range(CONFIRMATION), 9, 10, 16)


def wireshark(size: int, *, last: bool) -> str:
    """What ``wireshark`` does with a body of ``size`` octets: ``'refuse'`` where the 8 octets
    ``ssl_dissect_hnd_hello_ext_ech`` reads run past the hello, ``'warn'`` otherwise."""
    after = 0 if last else len(SELECTED)
    return 'refuse' if size + after < CONFIRMATION else 'warn'


def _cases() -> 'Iterator[tuple[tuple[int, bool], bytes, str, dict[Optional[str], Optional[str]]]]':
    """Each case of :data:`CASES`."""
    for size in SIZES:
        for last in (True, False):
            acts = {None: 'warn', 'wireshark': wireshark(size, last=last), 'dpkt': None, 'scapy': None}
            yield (size, last), bytes(range(size)), report(size), acts


#: Each case: its size and whether it ends its list, the body, the report, and what each value does:
#: ``'warn'``, ``'refuse'``, or :data:`None`, reading and building it silently.
CASES = list(_cases())

#: A TCP segment from port 443 to 50000 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\x01\xbb\xc3\x50' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def warned() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


def pattern(text: str) -> str:
    """The pattern of the report ``text``."""
    return rf'\[Extension {ECH}\] {re.escape(text)}$'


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
    def data(info: 'Any') -> 'Any':
        """The ``encrypted_client_hello`` body the message ``info`` holds carries."""
        message, = info.content
        return next(extension.data for extension in message.body.extensions if int(extension.type) == ECH)

    def check(self, proto: 'Any', wire: bytes, body: bytes, regex: str, act: 'Optional[str]') -> None:
        """``wire`` reads as ``proto`` keeping ``body``, as ``act`` has it."""
        from pcapkit.utilities.exceptions import ProtocolError

        if act == 'refuse':
            with warned() as messages, self.assertRaisesRegex(ProtocolError, regex):
                proto(wire, len(wire))
            self.assertEqual(messages, [])
            with mimic(None), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = proto(wire, len(wire))
            with warned() as messages:
                self.assertEqual(proto.from_data(parsed.info).data, wire)
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], regex)
            with self.assertRaisesRegex(ProtocolError, regex):
                proto.from_fields(**self.fields(parsed.info))
            return
        with warned() as messages:
            parsed = proto(wire, len(wire))
        self.assertEqual(self.data(parsed.info), body)
        self.assertEqual(len(messages), act == 'warn', messages)
        with warned() as rebuilt:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
        self.assertEqual(rebuilt, messages)
        if act == 'warn':
            self.assertRegex(messages[0], regex)
            with self.assertRaisesRegex(ProtocolError, regex):
                proto.from_fields(**self.fields(parsed.info))
        else:
            with reported() as logged:
                self.assertEqual(proto.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(logged, [])


class TlsTests(_Case):
    """Each body in a TLS record, under each value."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, body, text, acts in CASES:
            wire = tls_wire(body, last=case[1])
            for value, act in acts.items():
                with self.subTest(case=case, mimic=value, act=act), mimic(value):
                    self.check(TLS, wire, body, pattern(text), act)

    def test_a_refused_record_after_a_tcp_header_reads_as_raw_from_it_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for case, body, text, acts in CASES:
            if acts['wireshark'] != 'refuse':
                continue
            wire = tls_wire(body, last=case[1])
            segment = TCP_HEADER + LATER + wire + LATER
            with self.subTest(case=case), mimic('wireshark'), reported() as messages:
                parsed = TCP(segment, len(segment))
                self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2:Raw')
                self.assertIsInstance(parsed.payload.payload, Raw)
                self.assertEqual(parsed.payload.payload.data, wire + LATER)
                self.assertRegex(parsed.payload.payload.info.error, pattern(text))
                self.assertEqual(TCP.from_data(parsed.info).data, segment)
            self.assertEqual(messages, [])

    def test_a_fresh_construction_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Extension, Handshake, ServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for size in (0, 7, 9):
            body = bytes(range(size))
            for typed in (False, True):
                extensions = (Extension(type=43, data=b'\x03\x04'),
                              Extension(type=ExtensionType(ECH) if typed else ECH, data=body))
                made = ServerHello(version=0x0303, random=HRR_RANDOM, session_id=b'', cipher_suite=0x1301,
                                   compression_method=0, extensions=extensions)
                fields = {'content_type': 22, 'version': 0x0303, 'content': (
                    Handshake(msg_type=HandshakeType.server_hello if typed else 2, length=0, body=made),)}
                for value in (None, 'wireshark'):
                    with self.subTest(size=size, typed=typed, mimic=value), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, pattern(report(size))):
                        TLS.from_fields(**fields)
                for value in ('dpkt', 'scapy'):
                    with self.subTest(size=size, typed=typed, mimic=value), mimic(value), reported() as messages:
                        wire = TLS.from_fields(**fields).data
                        self.assertEqual(wire, tls_wire(body, last=True))
                        self.assertEqual(self.data(TLS(wire, len(wire)).info), body)
                    self.assertEqual(messages, [])

    def test_eight_octets_is_the_control(self) -> None:
        from pcapkit.protocols.application.ssl.data import ECHHelloRetryRequest
        from pcapkit.protocols.application.tls.protocol import TLS

        body = bytes(range(CONFIRMATION))
        for last in (True, False):
            wire = tls_wire(body, last=last)
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(last=last, mimic=value), mimic(value), reported() as messages:
                    parsed = TLS(wire, len(wire))
                    # NOTE: Scapy has no class for the type, so scapy keeps the octets.
                    self.assertEqual(self.data(parsed.info),
                                     body if value == 'scapy' else ECHHelloRetryRequest(confirmation=body))
                    self.assertEqual(TLS.from_data(parsed.info).data, wire)
                    self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                self.assertEqual(messages, [])


class DtlsTests(_Case):
    """A DTLS record reads as unset under ``dpkt`` and ``scapy``, and as ``wireshark`` has it there."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for case, body, text, acts in CASES:
            wire = dtls_wire(body, last=case[1])
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                act = acts[value if value == 'wireshark' else None]
                with self.subTest(case=case, mimic=value, act=act), mimic(value):
                    self.check(DTLS, wire, body, pattern(text), act)

    def test_eight_octets_is_the_control(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import ECHHelloRetryRequest

        body = bytes(range(CONFIRMATION))
        for last in (True, False):
            wire = dtls_wire(body, last=last)
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(last=last, mimic=value), mimic(value), reported() as messages:
                    parsed = DTLS(wire, len(wire))
                    self.assertEqual(self.data(parsed.info), ECHHelloRetryRequest(confirmation=body))
                    self.assertEqual(DTLS.from_data(parsed.info).data, wire)
                    self.assertEqual(DTLS.from_fields(**self.fields(parsed.info)).data, wire)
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
        """``TLS_Ext_Unknown`` keeps each body, in a ``HelloRetryRequest`` read after a ``ClientHello``
        offering TLS 1.3, as in a ``ServerHello`` read alone."""
        from scapy.layers.tls.extensions import TLS_Ext_Unknown
        from scapy.layers.tls.handshake import TLS13HelloRetryRequest
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession

        offer = tls_record(handshake(1, b'\x03\x03' + bytes(32) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                                     + vec(ext(43, vec(b'\x03\x04', 1)) + ext(51, vec(b'')))))
        for case, body, _, _ in (*CASES, ((CONFIRMATION, True), bytes(CONFIRMATION), '', {})):
            wire = tls_wire(body, last=case[1])
            session = TLS(offer, tls_session=tlsSession()).tls_session
            with self.subTest(case=case):
                message, = TLS(wire, tls_session=session).msg
                self.assertIsInstance(message, TLS13HelloRetryRequest)
                found, = (item for item in message.ext if item.type == ECH)
                self.assertIsInstance(found, TLS_Ext_Unknown)
                self.assertEqual(found.val, body)
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
