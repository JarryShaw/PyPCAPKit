# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, a ``ClientHello``'s one-octet ``server_name`` is refused, as Scapy 2.8.0 refuses it.

GitHub issue #3425, after #3395. Scapy 2.8.0's ``TLS_Ext_ServerName``
(``scapy/layers/tls/extensions.py``) reads its two-octet ``servernameslen`` past a one-octet
body, so ``_TLSMsgListField.m2i`` (``scapy/layers/tls/record.py``) keeps the hello and the
messages after it in its record as one ``Raw``. No ``ServerNameList`` (RFC 6066 section 3) reads
from one octet, so unset, ``wireshark`` and ``dpkt`` keep it as its octet: ``dpkt`` silently, and
the others warning of it on a parse and refusing it on a construction (#3447), as does a DTLS
record under ``scapy``, as Scapy dissects no DTLS. Under ``scapy``, such a TLS
``ClientHello`` is refused there alone (#3296), quietly: a record read on its own raises, and one
after a TCP header reads as ``Raw`` with all after it. A rebuild of one parsed unset passes,
warning, and a construction is refused. #3395 has the same octet refused in a ``ServerHello`` or
``EncryptedExtensions``, where the RFC defines the body empty.

Where Scapy is installed, it reads each case as the mimic does, on the release CI pins alone
(#3404). Every octet string is built here.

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

#: The values that keep the octet: ``dpkt`` silently, the others warning of it (#3447).
OTHERS = (None, 'wireshark', 'dpkt')

#: The warning of the octet, as :meth:`SSL._check_extension` words it (#3447).
CUT = r'\[Extension 0\] invalid server_name_list: length cut$'

#: The refusal, as :meth:`SSL._check_extension` words it.
PATTERN = r'\[Extension 0\] invalid server_name_list: one octet$'

#: One-octet bodies: a ``ServerNameList`` length needs two (RFC 6066 section 3).
ONE = (b'\x00', b'\x01', b'\xff')


def vec(data: bytes, width: int = 2) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body)


def handshake(msg_type: int, body: bytes) -> bytes:
    """A handshake message of ``msg_type``."""
    return bytes([msg_type]) + len(body).to_bytes(3, 'big') + body


def tls_record(*messages: bytes, version: int = 0x0303) -> bytes:
    """A TLS ``handshake`` record of ``messages``."""
    return b'\x16' + version.to_bytes(2, 'big') + vec(b''.join(messages))


def client_hello(*extensions: bytes, version: int = 0x0303) -> bytes:
    """A ``ClientHello`` offering TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.2) carrying ``extensions``."""
    return handshake(1, version.to_bytes(2, 'big') + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01')
                     + vec(b'\x00', 1) + vec(b''.join(extensions)))


#: A ``supported_versions`` offering TLS 1.3 (RFC 9846 section 4.3.1).
OFFER = ext(43, vec(b'\x03\x04', 1))
#: A whole ``ServerNameList`` naming ``example.com``.
HOST = vec(b'\x00' + vec(b'example.com'))
#: An empty ``EncryptedExtensions``, and a record of it.
ENCRYPTED = handshake(8, vec(b''))
LATER = tls_record(ENCRYPTED)


def cases(body: bytes) -> 'dict[str, tuple[bytes, tuple[bytes, ...]]]':
    """Each record holding a ``ClientHello`` whose ``server_name`` is ``body``, and the messages before it."""
    name = ext(0, body)
    return {
        'TLS 1.2 hello': (tls_record(client_hello(name)), ()),
        'before supported_versions': (tls_record(client_hello(name, OFFER)), ()),
        'after supported_versions': (tls_record(client_hello(OFFER, name)), ()),
        'a message after it': (tls_record(client_hello(name), ENCRYPTED), ()),
        'a message before it': (tls_record(ENCRYPTED, client_hello(name)), (ENCRYPTED,)),
        'a TLS 1.0 record': (tls_record(client_hello(name, version=0x0301), version=0x0301), ()),
    }


#: Every case of every one-octet body.
CASES = {(body, name): case for body in ONE for name, case in cases(body).items()}

#: A TCP segment from port 50000 to 443 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


def dtls_record(body: bytes) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying a ``ClientHello`` whose ``server_name`` is ``body``."""
    hello = (b'\xfe\xfd' + bytes(range(32)) + vec(b'', 1) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
             + vec(ext(0, body)))
    message = b'\x01' + len(hello).to_bytes(3, 'big') + bytes(5) + len(hello).to_bytes(3, 'big') + hello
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
    def server_name(info: 'Any') -> 'Any':
        """The ``server_name`` body of the ``ClientHello`` ``info`` holds."""
        from pcapkit.protocols.application.ssl.data import ClientHello

        hello, = (message.body for message in info.content if isinstance(message.body, ClientHello))
        name, = (extension.data for extension in hello.extensions if int(extension.type) == 0)
        return name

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
        """``messages`` report the octet's cut length, and nothing else (#3447)."""
        self.assertTrue(messages)
        for message in messages:
            self.assertRegex(message, CUT)

    def cut(self, proto: 'Any', wire: bytes, body: bytes) -> None:
        """``wire`` parses as ``proto`` keeping ``body`` and rebuilds, each warning of the cut
        length, and its construction is refused (#3447)."""
        from pcapkit.utilities.exceptions import ProtocolError

        with reported() as messages:
            parsed = proto(wire, len(wire))
            self.assertEqual(self.server_name(parsed.info), body)
        self.assertCut(messages)
        with reported() as messages:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
        self.assertCut(messages)
        with self.assertRaisesRegex(ProtocolError, CUT):
            proto.from_fields(**self.fields(parsed.info))


class ScapyTests(_Case):
    """Under ``scapy``, a TLS ``ClientHello`` whose ``server_name`` is one octet is refused."""

    def test_a_record_read_on_its_own_is_refused(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for (body, name), (wire, _) in CASES.items():
            with self.subTest(body=body.hex(), case=name), mimic('scapy'), warned() as messages:
                with self.assertRaisesRegex(ProtocolError, PATTERN):
                    TLS(wire, len(wire))
            self.assertEqual(messages, [])

    def test_a_segment_reads_as_raw_from_the_record_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for (body, name), (wire, _) in CASES.items():
            for before, after in ((b'', b''), (b'', LATER), (LATER, b''), (LATER, LATER)):
                with self.subTest(body=body.hex(), case=name, before=bool(before), after=bool(after)), \
                        mimic('scapy'):
                    parsed, messages = self.segment(before + wire + after)
                    self.assertEqual(messages, [])
                    self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2:Raw' if before else 'TCP:Raw')
                    raw = parsed.payload.payload if before else parsed.payload
                    self.assertIsInstance(raw, Raw)
                    self.assertEqual(raw.data, wire + after)
                    self.assertRegex(raw.info.error, PATTERN)

    def test_a_rebuild_of_one_parsed_unset_warns(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for (body, name), (wire, _) in CASES.items():
            with mimic(None):
                parsed = TLS(wire, len(wire))
            with self.subTest(body=body.hex(), case=name), mimic('scapy'), warned() as messages:
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], r'^TLS 1\.[023]: ' + PATTERN)

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ClientHello, Extension, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for (body, name), (wire, _) in CASES.items():
            with mimic(None):
                parsed = TLS(wire, len(wire))
            with self.subTest(body=body.hex(), case=name), mimic('scapy'), \
                    self.assertRaisesRegex(ProtocolError, PATTERN):
                TLS.from_fields(**self.fields(parsed.info))
        hello = ClientHello(version=0x0303, random=bytes(range(32)), session_id=b'', cookie=None,
                            cipher_suites=(0x1301,), compression_methods=(0,),
                            extensions=(Extension(type=0, data=b'\x01'),))
        content = (Handshake(msg_type=HandshakeType.client_hello, length=0, body=hello),)
        with mimic('scapy'), self.assertRaisesRegex(ProtocolError, PATTERN):
            TLS.from_fields(content_type=22, version=0x0303, content=content)
        with mimic(None), self.assertRaisesRegex(ProtocolError, CUT):
            TLS.from_fields(content_type=22, version=0x0303, content=content)
        with mimic('dpkt'), reported() as messages:
            made = TLS.from_fields(content_type=22, version=0x0303, content=content).data
            self.assertEqual(made.hex(), CASES[b'\x01', 'TLS 1.2 hello'][0].hex())
            self.assertEqual(self.server_name(TLS(made, len(made)).info), b'\x01')
        self.assertEqual(messages, [])

    def test_a_whole_list_and_shorter_bodies_are_the_controls(self) -> None:
        """No octets read as empty, as Scapy's ``MayEnd`` length reads them, and two octets as a list."""
        from pcapkit.protocols.application.ssl.data import Empty, ServerName, ServerNameList
        from pcapkit.protocols.application.tls.protocol import TLS

        expected = {
            b'': Empty(),
            b'\x00\x00': ServerNameList(server_name_list=()),
            HOST: ServerNameList(server_name_list=(ServerName(name_type=0, name=b'example.com'),)),
        }
        for body, data in expected.items():
            for name, (wire, _) in cases(body).items():
                with self.subTest(body=body.hex(), case=name), mimic('scapy'), reported() as messages:
                    parsed = TLS(wire, len(wire))
                    self.assertEqual(self.server_name(parsed.info), data)
                    self.assertEqual(TLS.from_data(parsed.info).data, wire)
                    self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                self.assertEqual(messages, [])

    def test_a_server_hello_keeps_its_own_refusal(self) -> None:
        """The octet in a ``ServerHello``, where the RFC defines the body empty, is #3395's alone."""
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        body = b'\x03\x03' + bytes(range(32, 64)) + vec(b'', 1) + b'\x13\x01\x00' + vec(ext(43, b'\x03\x04')
                                                                                      + ext(0, b'\x01'))
        wire = tls_record(handshake(2, body))
        with mimic('scapy'), self.assertRaisesRegex(ProtocolError, r'\[Extension 0\] invalid extension_data: '
                                                                    r'not empty$'):
            TLS(wire, len(wire))
        with mimic(None), warned():
            parsed = TLS(wire, len(wire))
        with mimic('scapy'), warned() as messages:
            self.assertEqual(TLS.from_data(parsed.info).data, wire)
        self.assertEqual(len(messages), 1, messages)

    def test_a_dtls_record_reads_as_unset(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for body in ONE:
            wire = dtls_record(body)
            for value in (*OTHERS, 'scapy'):
                with self.subTest(body=body.hex(), mimic=value), mimic(value):
                    self.cut(DTLS, wire, body)


class OtherValueTests(_Case):
    """Unset, ``wireshark`` and ``dpkt`` keep the octet: ``dpkt`` silently, the others warning of it."""

    def test_each_reads_rebuilds_and_builds_it(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for (body, name), (wire, _) in CASES.items():
            with self.subTest(body=body.hex(), case=name, mimic='dpkt'), mimic('dpkt'), reported() as messages:
                parsed = TLS(wire, len(wire))
                self.assertEqual(self.server_name(parsed.info), body)
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
                self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(messages, [])
            for value in (None, 'wireshark'):
                with self.subTest(body=body.hex(), case=name, mimic=value), mimic(value):
                    self.cut(TLS, wire, body)

    def test_a_segment_reads_on(self) -> None:
        for (body, name), (wire, _) in CASES.items():
            for value in OTHERS:
                with self.subTest(body=body.hex(), case=name, mimic=value), mimic(value):
                    parsed, messages = self.segment(wire + LATER)
                    if value == 'dpkt':
                        self.assertEqual(messages, [])
                    else:
                        self.assertCut(messages)
                    chain = str(parsed.protochain).split(':')
                    self.assertEqual((chain[0], chain[2], len(chain)), ('TCP', 'TLS 1.2', 3))
                    self.assertEqual(self.server_name(parsed.payload.info), body)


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

        for (body, name), (wire, before) in CASES.items():
            with self.subTest(body=body.hex(), case=name):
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

        first = TLS(CASES[b'\x01', 'TLS 1.2 hello'][0] + LATER)
        self.assertEqual([type(message) for message in first.msg], [Raw])
        self.assertEqual([type(message) for message in first.payload.msg], [TLSEncryptedExtensions])
        self.assertEqual(self.handler.records, [])

    def test_so_it_does_after_a_client_hello_offering_tls_13(self) -> None:
        """A second ``ClientHello``, as after a ``HelloRetryRequest``, reads as ``TLS13ClientHello`` would."""
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession
        from scapy.packet import Raw

        session = TLS(tls_record(client_hello(OFFER, ext(0, HOST))), tls_session=tlsSession()).tls_session
        wire = CASES[b'\x01', 'before supported_versions'][0]
        self.assertEqual([type(message) for message in TLS(wire, tls_session=session).msg], [Raw])
        self.assertEqual(self.handler.records, [])

    def test_a_whole_list_and_shorter_bodies_read(self) -> None:
        from scapy.layers.tls.extensions import TLS_Ext_ServerName
        from scapy.layers.tls.handshake import TLSClientHello
        from scapy.layers.tls.record import TLS

        for body, names in ((b'', []), (b'\x00\x00', []), (HOST, [b'example.com'])):
            with self.subTest(body=body.hex()):
                hello, = TLS(cases(body)['TLS 1.2 hello'][0]).msg
                self.assertIsInstance(hello, TLSClientHello)
                name, = hello.ext
                self.assertIsInstance(name, TLS_Ext_ServerName)
                self.assertEqual([item.servername for item in name.servernames], names)
                self.assertEqual(bytes(name.payload), b'')
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
