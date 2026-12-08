# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, a ``ServerHello`` with an empty ``key_share`` reads as Scapy 2.8.0 reads it.

GitHub issue #3408, after #3404. Scapy 2.8.0's ``TLS_Ext_KeyShare_SH``
(``scapy/layers/tls/keyexchange_tls13.py``) reads ``server_share`` through a ``PacketLenField``
bounded by the extension's ``len``, which reads no ``KeyShareEntry`` from no octets
(``scapy/fields.py``), so its ``post_dissection`` fails on the missing share and
``_TLSMsgListField.m2i`` (``scapy/layers/tls/record.py``) keeps the hello and the messages after
it in its record as one ``Raw``. Under ``scapy``, such a TLS ``ServerHello`` is refused, quietly:
a record read on its own raises, and one after a TCP header reads as ``Raw`` with all after it. A
rebuild of one parsed unset passes, warning, and a construction is refused.

Unset, ``wireshark`` and ``dpkt`` keep the body as its octets, as no ``KeyShareEntry``
(RFC 9846 section 4.3.8) reads from it, and so does a DTLS record under ``scapy``, as Scapy
dissects no DTLS: ``wireshark`` and ``dpkt`` silently, as Wireshark's dissector returns on no
octets, and unset warning of the ``group`` it cuts and refusing a construction (#3447), as does
a DTLS record under ``dpkt`` or ``scapy``. Where Scapy is installed, it reads each case as the
mimic does, on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import logging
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

#: The values that keep the body as its octets.
OTHERS = (None, 'wireshark', 'dpkt')

#: The refusal, as :meth:`SSL._check_extension` words it.
PATTERN = r'\[Extension 51\] invalid server_share: empty$'
#: The warning unset gives of the body, as :meth:`SSL._check_extension` words it (#3447).
CUT = r'\[Extension 51\] invalid server_share: shorter than 2 octets$'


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


def server_hello(*extensions: bytes) -> bytes:
    """A ``ServerHello`` of TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.3) carrying ``extensions``."""
    return handshake(2, b'\x03\x03' + bytes(range(32, 64)) + vec(b'', 1) + b'\x13\x01\x00'
                     + vec(b''.join(extensions)))


#: An empty ``key_share``, and the ``supported_versions`` selecting TLS 1.3 (RFC 9846 section 4.3.1).
EMPTY = ext(51, b'')
SELECTED = ext(43, b'\x03\x04')
#: A whole ``KeyShareServerHello``: an X25519 ``key_exchange`` (RFC 7748 section 6.1).
WHOLE = ext(51, b'\x00\x1d' + vec(bytes(range(32))))
#: An empty ``EncryptedExtensions``, and a record of it.
ENCRYPTED = handshake(8, vec(b''))
LATER = tls_record(ENCRYPTED)

#: Each record holding a ``ServerHello`` with an empty ``key_share``, and the messages before it.
CASES = {
    'TLS 1.2 hello': (tls_record(server_hello(EMPTY)), ()),
    'after supported_versions': (tls_record(server_hello(SELECTED, EMPTY)), ()),
    'before supported_versions': (tls_record(server_hello(EMPTY, SELECTED)), ()),
    'a message after it': (tls_record(server_hello(SELECTED, EMPTY), ENCRYPTED), ()),
    'a message before it': (tls_record(ENCRYPTED, server_hello(SELECTED, EMPTY)), (ENCRYPTED,)),
}

#: A TCP segment from port 50000 to 443 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


def dtls_record() -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying a ``ServerHello`` offering DTLS 1.3 with an empty ``key_share``."""
    body = b'\xfe\xfd' + bytes(range(32, 64)) + vec(b'', 1) + b'\x13\x01\x00' + vec(EMPTY + ext(43, b'\xfe\xfc'))
    message = b'\x02' + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body
    return b'\x16\xfe\xfd' + bytes(8) + vec(message)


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
    def key_share(info: 'Any') -> 'Any':
        """The ``key_share`` body of the ``ServerHello`` ``info`` holds."""
        from pcapkit.protocols.application.ssl.data import ServerHello

        hello, = (message.body for message in info.content if isinstance(message.body, ServerHello))
        share, = (extension.data for extension in hello.extensions if int(extension.type) == 51)
        return share

    def segment(self, payload: bytes) -> 'tuple[Any, list[str]]':
        """``payload`` after :data:`TCP_HEADER`, parsed and rebuilt exactly, and what the parse reported."""
        from pcapkit.protocols.transport.tcp.protocol import TCP

        wire = TCP_HEADER + payload
        with reported() as messages:
            parsed = TCP(wire, len(wire))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(TCP.from_data(parsed.info).data, wire)
        return parsed, messages

    def assertCut(self, messages: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``messages`` report the body's cut ``group``, and nothing else (#3447)."""
        self.assertTrue(messages)
        for message in messages:
            self.assertRegex(message, CUT)

    def cut(self, proto: 'Any', wire: bytes) -> None:
        """``wire`` parses as ``proto`` keeping the body and rebuilds, each warning of the cut
        ``group``, and its construction is refused (#3447)."""
        from pcapkit.utilities.exceptions import ProtocolError

        with reported() as messages:
            parsed = proto(wire, len(wire))
            self.assertEqual(self.key_share(parsed.info), b'')
        self.assertCut(messages)
        with reported() as messages:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
        self.assertCut(messages)
        with self.assertRaisesRegex(ProtocolError, CUT):
            proto.from_fields(**self.fields(parsed.info))


class ScapyTests(_Case):
    """Under ``scapy``, a TLS ``ServerHello`` with an empty ``key_share`` is refused."""

    def test_a_record_read_on_its_own_is_refused(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (wire, _) in CASES.items():
            with self.subTest(case=name), mimic('scapy'), warned() as messages:
                with self.assertRaisesRegex(ProtocolError, PATTERN):
                    TLS(wire, len(wire))
            self.assertEqual(messages, [])

    def test_a_segment_reads_as_raw_from_the_record_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, (wire, _) in CASES.items():
            for before, after in ((b'', b''), (b'', LATER), (LATER, b''), (LATER, LATER)):
                with self.subTest(case=name, before=bool(before), after=bool(after)), mimic('scapy'):
                    parsed, messages = self.segment(before + wire + after)
                    self.assertEqual(messages, [])
                    self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2:Raw' if before else 'TCP:Raw')
                    raw = parsed.payload.payload if before else parsed.payload
                    self.assertIsInstance(raw, Raw)
                    self.assertEqual(raw.data, wire + after)
                    self.assertRegex(raw.info.error, PATTERN)

    def test_a_rebuild_of_one_parsed_unset_warns(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for name, (wire, _) in CASES.items():
            with mimic(None):
                parsed = TLS(wire, len(wire))
            with self.subTest(case=name), mimic('scapy'), warned() as messages:
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], r'^TLS 1\.[23]: ' + PATTERN)

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Empty, Extension, Handshake, ServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (wire, _) in CASES.items():
            with mimic(None):
                parsed = TLS(wire, len(wire))
            with self.subTest(case=name), mimic('scapy'), self.assertRaisesRegex(ProtocolError, PATTERN):
                TLS.from_fields(**self.fields(parsed.info))
        for data in (b'', Empty()):
            hello = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'', cipher_suite=0x1301,
                                compression_method=0, extensions=(Extension(type=51, data=data),))
            content = (Handshake(msg_type=HandshakeType.server_hello, length=0, body=hello),)
            with self.subTest(data=data), mimic('scapy'), self.assertRaisesRegex(ProtocolError, PATTERN):
                TLS.from_fields(content_type=22, version=0x0303, content=content)
            with self.subTest(data=data, mimic=None), mimic(None), self.assertRaisesRegex(ProtocolError, CUT):
                TLS.from_fields(content_type=22, version=0x0303, content=content)
            with self.subTest(data=data, mimic='dpkt'), mimic('dpkt'), reported() as messages:
                made = TLS.from_fields(content_type=22, version=0x0303, content=content).data
                self.assertEqual(made.hex(), CASES['TLS 1.2 hello'][0].hex())
                self.assertEqual(self.key_share(TLS(made, len(made)).info), b'')
            self.assertEqual(messages, [])

    def test_a_whole_share_is_the_control(self) -> None:
        from pcapkit.protocols.application.ssl.data import KeyShareServerHello
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = tls_record(server_hello(SELECTED, WHOLE), ENCRYPTED)
        for value in (*OTHERS, 'scapy'):
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                parsed = TLS(wire, len(wire))
                share = self.key_share(parsed.info)
                self.assertIsInstance(share, KeyShareServerHello)
                self.assertEqual((int(share.server_share.group), share.server_share.key_exchange),
                                 (0x1D, bytes(range(32))))
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
                self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(messages, [])

    def test_a_dtls_record_reads_as_unset(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        wire = dtls_record()
        with mimic('wireshark'), reported() as messages:
            parsed = DTLS(wire, len(wire))
            self.assertEqual(self.key_share(parsed.info), b'')
            self.assertEqual(DTLS.from_data(parsed.info).data, wire)
            self.assertEqual(DTLS.from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages, [])
        for value in (None, 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                self.cut(DTLS, wire)


class OtherValueTests(_Case):
    """Unset, ``wireshark`` and ``dpkt`` keep the body as its octets: unset warning of it."""

    def test_each_reads_rebuilds_and_builds_it(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for name, (wire, _) in CASES.items():
            for value in ('wireshark', 'dpkt'):
                with self.subTest(case=name, mimic=value), mimic(value), reported() as messages:
                    parsed = TLS(wire, len(wire))
                    self.assertEqual(self.key_share(parsed.info), b'')
                    self.assertEqual(TLS.from_data(parsed.info).data, wire)
                    self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                self.assertEqual(messages, [])
            with self.subTest(case=name, mimic=None), mimic(None):
                self.cut(TLS, wire)

    def test_a_segment_reads_on(self) -> None:
        for name, (wire, _) in CASES.items():
            for value in OTHERS:
                with self.subTest(case=name, mimic=value), mimic(value):
                    parsed, messages = self.segment(wire + LATER)
                    if value is None:
                        self.assertCut(messages)
                    else:
                        self.assertEqual(messages, [])
                    chain = str(parsed.protochain).split(':')
                    self.assertEqual((chain[0], chain[2], len(chain)), ('TCP', 'TLS 1.2', 3))
                    self.assertEqual(self.key_share(parsed.payload.info), b'')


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

    def test_the_hello_and_the_rest_of_its_record_are_raw(self) -> None:
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        for name, (wire, before) in CASES.items():
            with self.subTest(case=name):
                messages = TLS(wire).msg
                self.assertEqual([type(message).__name__ for message in messages[:-1]],
                                 ['TLSEncryptedExtensions'] * len(before))
                self.assertIs(type(messages[-1]), Raw)
                self.assertEqual(messages[-1].load.hex(), wire[5 + sum(map(len, before)):].hex())
        self.assertEqual(self.handler.records, [])

    def test_a_record_after_it_reads_on(self) -> None:
        from scapy.layers.tls.handshake import TLSEncryptedExtensions
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        first = TLS(CASES['TLS 1.2 hello'][0] + LATER)
        self.assertEqual([type(message) for message in first.msg], [Raw])
        self.assertEqual([type(message) for message in first.payload.msg], [TLSEncryptedExtensions])
        self.assertEqual(self.handler.records, [])

    def test_so_it_does_after_a_client_hello_offering_tls_13(self) -> None:
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession
        from scapy.packet import Raw

        offer = ext(43, vec(b'\x03\x04', 1)) + ext(51, vec(WHOLE[4:]))
        client = tls_record(handshake(1, b'\x03\x03' + bytes(32) + vec(b'', 1) + vec(b'\x13\x01')
                                      + vec(b'\x00', 1) + vec(offer)))
        session = TLS(client, tls_session=tlsSession()).tls_session.mirror()
        wire = CASES['after supported_versions'][0]
        self.assertEqual([type(message) for message in TLS(wire, tls_session=session).msg], [Raw])
        self.assertEqual(self.handler.records, [])

    def test_a_whole_share_reads(self) -> None:
        from scapy.layers.tls.handshake import TLSServerHello
        from scapy.layers.tls.keyexchange_tls13 import KeyShareEntry, TLS_Ext_KeyShare_SH
        from scapy.layers.tls.record import TLS

        hello, = TLS(tls_record(server_hello(SELECTED, WHOLE))).msg
        self.assertIsInstance(hello, TLSServerHello)
        share = hello.ext[-1]
        self.assertIsInstance(share, TLS_Ext_KeyShare_SH)
        self.assertIsInstance(share.server_share, KeyShareEntry)
        self.assertEqual(share.server_share.key_exchange, bytes(range(32)))
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
