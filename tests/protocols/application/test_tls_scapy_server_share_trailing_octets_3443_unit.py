# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, the octets after a ``ServerHello``'s ``KeyShareEntry`` read as
Scapy 2.8.0 splits them.

GitHub issue #3443, after #3442. ``TLS_Ext_KeyShare_SH`` reads its ``server_share`` through a
``PacketLenField`` bounded by the extension's ``len``, and ``KeyShareEntry.extract_padding`` hands
back the octets after the entry as padding (``scapy/layers/tls/keyexchange_tls13.py``).
``_TLSMsgListField.getfield`` takes the first padding it finds in the hello as the rest of the
record (``scapy/layers/tls/record.py``), so it reads those octets as the next message: ``Raw``
where no handshake class reads them.

Under ``scapy``, the hello's first ``key_share`` reads from its entry, and the octets after it are a
``ServerShareTail`` after the hello in the record's content, silently. A rebuild and a construction
under any value write such a tail back after the entry, so each round trip is byte-exact, and
already-encoded ``bytes`` after the hello as a message of their own. Unset, ``wireshark`` and
``dpkt`` keep the octets in the ``key_share``, as does a DTLS record under ``scapy``, which
``test_tls_server_share_trailing_octets_3474_unit.py`` covers (#3474). The departures
the row records: Scapy reads them as messages where a handshake class does, keeps the record's
messages after the hello as its padding, and splits a later ``key_share``'s too. Where Scapy is
installed, it reads each case as the row says, on the release CI pins alone (#3404). Every octet
string is built here.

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
HAS_CRYPTOGRAPHY = importlib.util.find_spec('cryptography') is not None

#: The values that keep the octets in the ``key_share``, and those of them that warn of them (#3474).
OTHERS = (None, 'wireshark', 'dpkt')
STRICT = (None, 'wireshark')

#: The ``random`` of a ``HelloRetryRequest`` (RFC 9846 section 4.2.3).
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')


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


def server_hello(*extensions: bytes, random: bytes = bytes(range(32, 64))) -> bytes:
    """A ``ServerHello`` of TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.3) carrying ``extensions``."""
    return handshake(2, b'\x03\x03' + random + vec(b'', 1) + b'\x13\x01\x00' + vec(b''.join(extensions)))


#: A ``supported_versions`` selecting TLS 1.3, and one offering it (RFC 9846 section 4.3.1).
SELECT = ext(43, b'\x03\x04')
OFFER = ext(43, vec(b'\x03\x04', 1))
#: An empty ``EncryptedExtensions``, and a record of it.
ENCRYPTED = handshake(8, vec(b''))
LATER = tls_record(ENCRYPTED)
#: An X25519 ``KeyShareEntry`` (RFC 7748 section 6.1), one of the uncompressed secp256r1 generator,
#: a point on its curve (SEC 2 section 2.4.2), and one of a group no registry assigns.
X25519 = b'\x00\x1d' + vec(bytes(range(32)))
P256 = b'\x00\x17' + vec(bytes.fromhex(
    '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'))
UNKNOWN = b'\x12\x34' + vec(b'\x01')
#: An X25519 ``KeyShareEntry`` whose key is a 31-octet string, which no X25519 key is.
BAD_X25519 = b'\x00\x1d' + vec(bytes(31))

#: The octets after the entry, by case, and whether Scapy reads them as ``Raw``: under 4 octets no
#: handshake class reads them; otherwise a class reads them as messages, which the row departs from.
TAILS = {
    'one octet': (b'\x00', True),
    'two octets': (b'\x00\x00', True),
    'three octets': (b'\x01\x02\x03', True),
    'four zero octets': (bytes(4), False),
    'a ServerHelloDone': (handshake(14, b''), False),
    'an EncryptedExtensions': (ENCRYPTED, False),
    'a whole ServerHello': (server_hello(SELECT, ext(51, X25519)), False),
}

#: Already-encoded messages a construction is handed after a hello, as a message of their own.
ENCODED = {
    'a Certificate': handshake(11, b'\x00' + vec(vec(b'\x01\x02\x03', 3), 3)),
    'a ServerHelloDone': handshake(14, b''),
    'a HelloRequest': bytes(4),
    'an EncryptedExtensions': ENCRYPTED,
    'a whole ServerHello': server_hello(SELECT, ext(51, X25519)),
}

#: The hellos, by case: the entry, and the hello of its ``key_share`` body.
LAYOUTS = {
    'TLS 1.3, key_share last': (X25519, lambda body: server_hello(SELECT, ext(51, body))),
    'TLS 1.3, key_share first': (X25519, lambda body: server_hello(ext(51, body), SELECT)),
    'TLS 1.2, X25519': (X25519, lambda body: server_hello(ext(51, body))),
    'TLS 1.3, secp256r1': (P256, lambda body: server_hello(SELECT, ext(51, body))),
    'TLS 1.3, an unknown group': (UNKNOWN, lambda body: server_hello(SELECT, ext(51, body))),
}

#: A TCP segment from port 443 to 50000 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\x01\xbb\xc3\x50' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


def cases() -> 'Iterator[tuple[tuple[str, str, str], bytes, bytes, bytes, tuple[bytes, ...], tuple[bytes, ...], bool]]':  # pylint: disable=line-too-long
    """Each record, by ``(layout, tail, record)``: the entry, the octets after it, the record, the
    messages before and after the hello in it, and whether Scapy reads the octets as ``Raw``."""
    for layout, (entry, make) in LAYOUTS.items():
        for tail, (octets, raw) in TAILS.items():
            hello = make(entry + octets)
            records = {
                'alone': ((), ()),
                'a message after it': ((), (ENCRYPTED,)),
                'a message before it': ((ENCRYPTED,), ()),
            }
            for name, (before, after) in records.items():
                yield (layout, tail, name), entry, octets, tls_record(*before, hello, *after), before, after, raw


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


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
    def tail(octets: bytes) -> 'Any':
        """The content item the octets after an entry read as under ``scapy``."""
        from pcapkit.protocols.application.ssl.data import ServerShareTail

        return ServerShareTail(data=octets)

    @staticmethod
    def hello_message() -> 'Any':
        """A ``ServerHello`` of an X25519 share, as data models."""
        from pcapkit.protocols.application.ssl.data import (Extension, Handshake, KeyShareEntry,
                                                            KeyShareServerHello, ServerHello)

        share = KeyShareServerHello(server_share=KeyShareEntry(group=0x1d, key_exchange=X25519[4:]))
        hello = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'', cipher_suite=0x1301,
                            compression_method=0, extensions=(Extension(type=43, data=b'\x03\x04'),
                                                              Extension(type=51, data=share)))
        return Handshake(msg_type=2, length=0, body=hello)

    @staticmethod
    def key_shares(message: 'Any') -> 'list[Any]':
        """The ``extension_data`` of each ``key_share`` of the hello ``message`` holds."""
        return [extension.data for extension in message.body.extensions if int(extension.type) == 51]

    def assertRoundTrips(self, wire: bytes) -> 'Any':  # pylint: disable=invalid-name
        """``wire`` parsed, rebuilt and constructed exactly, silently, under the current value."""
        from pcapkit.protocols.application.tls.protocol import TLS

        with reported() as messages:
            parsed = TLS(wire, len(wire))
            self.assertEqual(TLS.from_data(parsed.info).data, wire)
            self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages, [])
        return parsed.info


class ScapyTests(_Case):
    """Under ``scapy``, the hello reads from its entry and the octets after it follow it."""

    def test_the_octets_follow_the_hello(self) -> None:
        from pcapkit.protocols.application.ssl.data import (Handshake, KeyShareServerHello,
                                                            ServerHello)

        for case, entry, octets, wire, before, after, _ in cases():
            with self.subTest(case=case), mimic('scapy'):
                info = self.assertRoundTrips(wire)
                content = info.content
                self.assertEqual(len(content), len(before) + 2 + len(after))
                hello = content[len(before)]
                self.assertIsInstance(hello, Handshake)
                self.assertIsInstance(hello.body, ServerHello)
                self.assertEqual(content[len(before) + 1], self.tail(octets))
                self.assertTrue(all(isinstance(message, Handshake) for message in content[len(before) + 2:]))
                share, = self.key_shares(hello)
                self.assertIsInstance(share, KeyShareServerHello)
                self.assertEqual((int(share.server_share.group), share.server_share.key_exchange),
                                 (int.from_bytes(entry[:2], 'big'), entry[4:]))
                # the hello's length is the wire's, which counts the octets
                start = 5 + sum(map(len, before))
                self.assertEqual(hello.length, int.from_bytes(wire[start + 1:start + 4], 'big'))

    def test_a_segment_reads_on(self) -> None:
        for case, _, octets, wire, before, _, _ in cases():
            with self.subTest(case=case), mimic('scapy'), reported() as messages:
                from pcapkit.protocols.transport.tcp.protocol import TCP

                segment = TCP_HEADER + wire + LATER
                parsed = TCP(segment, len(segment))
                self.assertEqual(len(parsed.protochain), 3)
                self.assertEqual(parsed.payload.payload.data, LATER)
                self.assertEqual(parsed.payload.info.content[len(before) + 1], self.tail(octets))
                self.assertEqual(TCP.from_data(parsed.info).data, segment)
            self.assertEqual(messages, [])

    def test_a_fresh_construction_by_enum_or_int(self) -> None:
        """A hello built from data models, its types given as members or as codes, and a tail after
        it, which every value writes after the entry."""
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import (Extension, Handshake, KeyShareEntry,
                                                            KeyShareServerHello, ServerHello)
        from pcapkit.protocols.application.tls.protocol import TLS

        for typed in (False, True):
            share = KeyShareServerHello(server_share=KeyShareEntry(group=0x1d, key_exchange=X25519[4:]))
            extensions = (Extension(type=ExtensionType(43) if typed else 43, data=b'\x03\x04'),
                          Extension(type=ExtensionType(51) if typed else 51, data=share))
            hello = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'', cipher_suite=0x1301,
                                compression_method=0, extensions=extensions)
            message = Handshake(msg_type=HandshakeType(2) if typed else 2, length=0, body=hello)
            fields = {'content_type': 22, 'version': 0x0303, 'content': (message, self.tail(b'\x00\x00'))}
            wire = tls_record(server_hello(SELECT, ext(51, X25519 + b'\x00\x00')))
            # NOTE: unset and wireshark refuse the octets on a construction (#3474).
            for value in ('dpkt', 'scapy'):
                with self.subTest(typed=typed, mimic=value), mimic(value), reported() as messages:
                    self.assertEqual(TLS.from_fields(**fields).data, wire)
                self.assertEqual(messages, [])
        with mimic('scapy'):
            self.assertEqual(TLS(wire, len(wire)).info.content[1], self.tail(b'\x00\x00'))

    def test_encoded_messages_after_the_hello_stay_messages(self) -> None:
        """Already-encoded octets after a hello are written as a message of their own under every
        value, and read back as one."""
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        hello = server_hello(SELECT, ext(51, X25519))
        for name, encoded in ENCODED.items():
            wire = tls_record(hello, encoded)
            for value in (*OTHERS, 'scapy'):
                with self.subTest(case=name, mimic=value), mimic(value), reported() as messages:
                    content = (self.hello_message(), encoded)
                    self.assertEqual(TLS.from_fields(content_type=22, version=0x0303, content=content).data, wire)
                    info = self.assertRoundTrips(wire)
                    self.assertTrue(all(isinstance(message, Handshake) for message in info.content))
                self.assertEqual(messages, [])

    def test_a_tail_rebuilds_under_every_value(self) -> None:
        """A record read under ``scapy`` rebuilds exactly under each value, as the tail says where
        its octets go, whichever value writes it; unset and ``wireshark`` warn of them (#3474)."""
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, _, octets, wire, _, _, _ in cases():
            with mimic('scapy'):
                info = TLS(wire, len(wire)).info
            self.assertIn(self.tail(octets), info.content)
            for value in OTHERS:
                with self.subTest(case=case, mimic=value), mimic(value), reported() as messages:
                    self.assertEqual(TLS.from_data(info).data, wire)
                unit = 'octets' if len(octets) > 1 else 'octet'
                report = f'invalid extension_data: {len(octets)} {unit} after server_share'
                self.assertEqual([message.split(': ')[0] for message in messages if message.endswith(report)],
                                 ['logged', 'warned'] if value in STRICT else [], messages)
                self.assertEqual(len(messages), 2 * (value in STRICT), messages)

    def test_the_controls_read_as_unset(self) -> None:
        """No octets after the entry, a ``HelloRetryRequest``, a key past its octets, and the octets
        after a later ``key_share`` of the hello; a ``key_share`` of another message is a placement
        TLS 1.3 does not list, which is refused (#3528)."""
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        controls = {
            'no octets after the entry': server_hello(SELECT, ext(51, X25519)),
            'a HelloRetryRequest': server_hello(SELECT, ext(51, b'\x00\x1d\x00\x00'), random=HRR_RANDOM),
            'a key past its octets': server_hello(SELECT, ext(51, b'\x12\x34\x00\x05\x00')),
            'an EncryptedExtensions': handshake(8, vec(ext(51, X25519 + b'\x00'))),
            'a later key_share': server_hello(SELECT, ext(51, X25519), ext(51, X25519 + b'\x00')),
        }
        for name, message in controls.items():
            wire = tls_record(message)
            with self.subTest(case=name):
                if name == 'an EncryptedExtensions':
                    placed = r'\[Extension 51\] invalid placement: not specified for encrypted_extensions in TLS 1\.3$'
                    with mimic('scapy'), self.assertRaisesRegex(ProtocolError, placed):
                        TLS(wire, len(wire))
                    continue
                # NOTE: unset warns of a later key_share's octets (#3474).
                with mimic(None), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    unset = TLS(wire, len(wire)).info
                with mimic('scapy'):
                    info = self.assertRoundTrips(wire)
                self.assertTrue(all(isinstance(item, Handshake) for item in info.content))
                self.assertEqual(info.content, unset.content)

    def test_only_the_first_key_share_splits(self) -> None:
        """The later one reads from its entry, keeping its octets as that ``key_share``'s (#3474)."""
        from pcapkit.corekit.schema.declared_length import replay_declared
        from pcapkit.protocols.application.ssl.data import KeyShareServerHello

        wire = tls_record(server_hello(SELECT, ext(51, X25519 + b'\x01'), ext(51, X25519 + b'\x02')))
        with mimic('scapy'):
            info = self.assertRoundTrips(wire)
        hello, octets = info.content
        first, second = self.key_shares(hello)
        self.assertIsInstance(first, KeyShareServerHello)
        self.assertIsInstance(second, KeyShareServerHello)
        self.assertEqual((replay_declared(first), replay_declared(second), octets),
                         (None, X25519 + b'\x02', self.tail(b'\x01')))

    def test_a_tail_with_no_share_before_it_is_written_as_its_octets(self) -> None:
        """Only a ``KeyShareServerHello`` right before it takes a tail back; one after a body kept
        raw, or opening the content, is written as its octets."""
        from pcapkit.protocols.application.tls.protocol import TLS

        raw = server_hello(SELECT, ext(51, b'\x12\x34\x00\x05\x00'))
        with mimic('scapy'):
            hello, = TLS(tls_record(raw), len(tls_record(raw))).info.content
            built = TLS.from_fields(content_type=22, version=0x0303, content=(hello, self.tail(ENCRYPTED))).data
            self.assertEqual(built, tls_record(raw, ENCRYPTED))
            content = (self.tail(ENCRYPTED), self.hello_message())
            built = TLS.from_fields(content_type=22, version=0x0303, content=content).data
            self.assertEqual(built, tls_record(ENCRYPTED, server_hello(SELECT, ext(51, X25519))))

    def test_a_registered_parser_reading_no_share_keeps_the_octets(self) -> None:
        """A parser registered for ``key_share`` that reads no ``KeyShareServerHello`` from the entry
        splits nothing."""
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.protocols.application.ssl.protocol import SSL

        def parse(ext_type: 'Any', schema: 'Any', *, msg_type: 'Any') -> bytes:  # pylint: disable=unused-argument
            return b'read'

        def make(*args: 'Any', **kwargs: 'Any') -> 'Any':
            raise AssertionError('not constructed')

        wire = tls_record(server_hello(SELECT, ext(51, X25519 + b'\x00')))
        with mimic('scapy'), mock.patch.dict(SSL.__extension__, {ExtensionType.key_share: (parse, make)}):
            info = self.assertRoundTrips(wire)
        hello, = info.content
        self.assertEqual(self.key_shares(hello), [X25519 + b'\x00'])

    def test_without_cryptography_an_empty_curve_key_is_refused(self) -> None:
        """With no ``cryptography`` to import keys with, the entry is still held to the rule an empty
        curve key breaks, with octets after it or not, and a key no import is tried on splits."""
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        empty = b'\x00\x1d' + vec(b'')
        loader = 'pcapkit.protocols.application.ssl.protocol._load_cryptography'
        with mimic('scapy'), mock.patch(loader, return_value=None):
            for octets in (b'', b'\x00'):
                wire = tls_record(server_hello(SELECT, ext(51, empty + octets)))
                with self.subTest(octets=octets), self.assertRaisesRegex(ProtocolError, r'invalid key_exchange: empty'):
                    TLS(wire, len(wire))
            info = self.assertRoundTrips(tls_record(server_hello(SELECT, ext(51, BAD_X25519 + b'\x00'))))
        self.assertEqual(info.content[1], self.tail(b'\x00'))

    def test_each_dumper_writes_the_tail(self) -> None:
        """The ``json``, ``tree``, ``plist`` and ``xml`` writers each write a record carrying a tail,
        its octets included, through the class the extractor picks for the format."""
        import json
        import os
        import plistlib
        import tempfile

        from pcapkit.dumpkit.common import make_dumper
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = tls_record(server_hello(SELECT, ext(51, X25519 + b'\xab\xcd')), ENCRYPTED)
        with mimic('scapy'):
            info = TLS(wire, len(wire)).info
        with tempfile.TemporaryDirectory() as tmp:
            for fmt in ('json', 'tree', 'plist', 'xml'):
                output, _ = Extractor.__output__[fmt]
                path = os.path.join(tmp, fmt)
                with self.subTest(fmt=fmt):
                    make_dumper(getattr(output, 'klass', output))(path)(info, name='Frame 1')
                    with open(path, 'rb') as file:
                        text = file.read()
                    if fmt == 'json':
                        items = json.loads(text)['Frame 1']['content']['value']
                        self.assertEqual((items[1]['data']['hex'], len(items)), ('abcd', 3))
                    elif fmt == 'tree':
                        self.assertIn(b'|-- data -> ab cd\n', text)
                    else:
                        items = plistlib.loads(text)['Frame 1']['content']['value']
                        self.assertEqual((items[1], len(items)), ({'data': b'\xab\xcd'}, 3))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, 'cryptography not installed')
    def test_a_key_scapy_cannot_import_is_still_refused(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        wire = tls_record(server_hello(SELECT, ext(51, BAD_X25519 + b'\x00')))
        with mimic('scapy'), self.assertRaisesRegex(ProtocolError, r'invalid key_exchange: not a public key'):
            TLS(wire, len(wire))

    def test_a_dtls_record_reads_as_unset(self) -> None:
        """With no tail, as #3474's module has each value read it."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        tls = server_hello(SELECT, ext(51, X25519 + b'\x00\x00'))
        fields = b'\xfe\xfd' + tls[6:]
        message = b'\x02' + len(fields).to_bytes(3, 'big') + bytes(5) + len(fields).to_bytes(3, 'big')
        wire = b'\x16\xfe\xfd' + bytes(8) + vec(message + fields)
        content = {}
        for value in (*OTHERS, 'scapy'):
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = DTLS(wire, len(wire))
                self.assertEqual(DTLS.from_data(parsed.info).data, wire)
            content[value] = parsed.info.content
        self.assertEqual(len(content['scapy']), 1)
        self.assertEqual(content['scapy'], content[None])


class OtherValueTests(_Case):
    """Unset, ``wireshark`` and ``dpkt`` keep the octets in the ``key_share``, which reads from its
    entry; #3474's module has what each reports."""

    def test_each_keeps_the_octets_in_the_key_share(self) -> None:
        from pcapkit.corekit.schema.declared_length import replay_declared
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, entry, octets, wire, before, after, _ in cases():
            for value in OTHERS:
                with self.subTest(case=case, mimic=value), mimic(value), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    info = TLS(wire, len(wire)).info
                    self.assertEqual(TLS.from_data(info).data, wire)
                    self.assertEqual(len(info.content), len(before) + 1 + len(after))
                    self.assertTrue(all(isinstance(message, Handshake) for message in info.content))
                    share, = self.key_shares(info.content[len(before)])
                    self.assertEqual(replay_declared(share), entry + octets)


class _Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads each case as the row says, and logs nothing of it."""

    def setUp(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.config import conf
            from scapy.layers.tls import record  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)
        if not conf.crypto_valid:  # Scapy then dissects no TLS record, failing on the HMAC it lacks
            self.skipTest('cryptography not installed')
        self.handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(self.handler)
        self.addCleanup(logger.removeHandler, self.handler)
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.DEBUG)

    def assertOverwrites(self) -> None:  # pylint: disable=invalid-name
        """Scapy logs only that a hello's second share overwrites its first, as session state."""
        self.assertEqual([record.msg for record in self.handler.records],
                         ['TLS: overwriting previous server key share [%s]'])

    @staticmethod
    def server_share(hello: 'Any') -> 'tuple[str, bytes]':
        """The class of the hello's first ``key_share``, and its ``server_share``'s octets."""
        share = next(extension for extension in hello.ext if extension.type == 51)
        return type(share).__name__, bytes(share.server_share)

    def test_the_hello_reads_its_entry_and_the_octets_follow_it(self) -> None:
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        for (layout, tail, name), entry, octets, wire, before, _, raw in cases():
            if not raw or name == 'a message after it':
                continue
            with self.subTest(case=(layout, tail, name)):
                messages = TLS(wire).msg
                self.assertEqual([type(message).__name__ for message in messages],
                                 ['TLSEncryptedExtensions'] * len(before) + ['TLSServerHello', 'Raw'])
                self.assertEqual(self.server_share(messages[-2]), ('TLS_Ext_KeyShare_SH', entry))
                self.assertIs(type(messages[-1]), Raw)
                self.assertEqual(messages[-1].load, octets)
        self.assertEqual(self.handler.records, [])

    def test_the_departures(self) -> None:
        """Scapy reads the octets as messages where a handshake class reads them, keeps the record's
        messages after the hello as its padding, and splits a later ``key_share``'s octets too."""
        from scapy.layers.tls.record import TLS
        from scapy.packet import Padding, Raw

        hello = server_hello(SELECT, ext(51, X25519 + TAILS['a ServerHelloDone'][0]))
        self.assertEqual([type(message).__name__ for message in TLS(tls_record(hello)).msg],
                         ['TLSServerHello', 'TLSServerHelloDone'])
        hello = server_hello(SELECT, ext(51, X25519 + TAILS['an EncryptedExtensions'][0]))
        self.assertEqual([type(message).__name__ for message in TLS(tls_record(hello)).msg],
                         ['TLSServerHello', 'TLSEncryptedExtensions'])

        hello = server_hello(SELECT, ext(51, X25519 + b'\x00\x00'))
        first, second = TLS(tls_record(hello, ENCRYPTED)).msg
        self.assertEqual(self.server_share(first), ('TLS_Ext_KeyShare_SH', X25519))
        self.assertIs(type(first.payload), Padding)
        self.assertEqual(first.payload.load, ENCRYPTED)
        self.assertIs(type(second), Raw)
        self.assertEqual(second.load, b'\x00\x00')
        self.assertEqual(self.handler.records, [])

        hello = server_hello(SELECT, ext(51, X25519), ext(51, X25519 + b'\x00'))
        messages = TLS(tls_record(hello)).msg
        self.assertEqual([type(message) for message in messages[1:]], [Raw])
        self.assertEqual(messages[1].load, b'\x00')
        self.assertOverwrites()

    def test_only_the_first_padding_splits(self) -> None:
        from scapy.layers.tls.record import TLS

        hello = server_hello(SELECT, ext(51, X25519 + b'\x01'), ext(51, X25519 + b'\x02'))
        messages = TLS(tls_record(hello)).msg
        self.assertEqual([type(message).__name__ for message in messages], ['TLSServerHello', 'Raw'])
        self.assertEqual(messages[1].load, b'\x01')
        self.assertOverwrites()

    def test_the_controls_are_one_message(self) -> None:
        """No octets after the entry, with the record's later messages then read on, and a
        ``HelloRetryRequest`` after a ``ClientHello`` offering TLS 1.3, whose
        ``TLS_Ext_KeyShare_HRR`` keeps the octets after its group as a ``Raw`` payload."""
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession
        from scapy.packet import NoPayload

        hello, = TLS(tls_record(server_hello(SELECT, ext(51, X25519)))).msg
        self.assertEqual(self.server_share(hello), ('TLS_Ext_KeyShare_SH', X25519))
        hello, later = TLS(tls_record(server_hello(SELECT, ext(51, X25519)), ENCRYPTED)).msg
        self.assertEqual((type(hello.payload), type(later).__name__), (NoPayload, 'TLSEncryptedExtensions'))

        client = handshake(1, b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                           + vec(OFFER + ext(51, vec(b''))))
        session = TLS(tls_record(client), tls_session=tlsSession()).tls_session
        retry = server_hello(SELECT, ext(51, b'\x00\x1d\x00\x00'), random=HRR_RANDOM)
        hello, = TLS(tls_record(retry), tls_session=session).msg
        self.assertEqual(type(hello).__name__, 'TLS13HelloRetryRequest')
        self.assertEqual(bytes(hello.ext[-1].payload), b'\x00\x00')
        self.assertEqual(self.handler.records, [])


if __name__ == '__main__':
    unittest.main()
