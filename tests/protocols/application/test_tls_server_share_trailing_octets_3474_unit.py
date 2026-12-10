# -*- coding: utf-8 -*-
"""A ``ServerHello``'s ``key_share`` holding octets after its ``KeyShareEntry`` reads from the
entry, warns on a parse and is refused on a construction.

GitHub issue #3474, after #3443. RFC 9846 section 4.3.8 gives a ``ServerHello``'s ``key_share``
exactly one ``KeyShareEntry``, its ``server_share``. Unset, such a body reads the entry, keeps its
octets as the share's ``__declared__``, which a rebuild writes, warns once on a parse and a rebuild,
and is refused on a construction, whether the octets are given in the ``key_share``, as its
``__declared__`` or as a ``ServerShareTail`` after the hello.

tshark 5.0.0 reads the entry and flags the rest, "2 trailing bytes were unprocessed" (Expert Info,
Warning/Protocol, from ``ssl_end_vector`` in ``epan/dissectors/packet-tls-utils.c``), so
``wireshark`` is as unset (#3316). dpkt 1.9.8's ``parse_extensions`` keeps the body raw, so ``dpkt``
reads and builds a TLS one silently. ``scapy`` reads a TLS one as #3443 has it, silently. A DTLS
record is as unset under every value, as neither dpkt nor Scapy dissects DTLS. The whole body's
rejected read is quiet, as #2514 has it. A ``HelloRetryRequest``'s, an ``EncryptedExtensions``'
and one whose entry runs past the body are not this rule's. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import re
import sys
import threading
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.utilities._harness import capture

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site, pure Python.
__tier__ = 'LATEST'

HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: The values that warn on a parse and refuse a construction, in a TLS record.
STRICT = (None, 'wireshark')
#: Every value.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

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


def dtls_record(tls: bytes) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying the TLS ``ServerHello`` message ``tls`` as a DTLS one
    (RFC 6347 section 4.2.2)."""
    fields = b'\xfe\xfd' + tls[6:]
    header = b'\x02' + len(fields).to_bytes(3, 'big') + bytes(5) + len(fields).to_bytes(3, 'big')
    return b'\x16\xfe\xfd' + bytes(8) + vec(header + fields)


#: A ``supported_versions`` selecting TLS 1.3 (RFC 9846 section 4.3.1).
SELECT = ext(43, b'\x03\x04')
#: An empty ``EncryptedExtensions``, and a record of it.
ENCRYPTED = handshake(8, vec(b''))
LATER = tls_record(ENCRYPTED)
#: An X25519 ``KeyShareEntry`` (RFC 7748 section 6.1), one of the uncompressed secp256r1 generator
#: (SEC 2 section 2.4.2), and one of a group no registry assigns.
X25519 = b'\x00\x1d' + vec(bytes(range(32)))
P256 = b'\x00\x17' + vec(bytes.fromhex(
    '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'))
UNKNOWN = b'\x12\x34' + vec(b'\x01')

#: The octets after the entry, by case: tshark's 4 zero octets among them.
TAILS = {
    'one octet': b'\x00',
    'two octets': b'\x01\x02',
    'four zero octets': bytes(4),
    'an EncryptedExtensions': ENCRYPTED,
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


def report(octets: bytes) -> str:
    """The pattern of the report of ``octets`` after the entry."""
    unit = 'octets' if len(octets) > 1 else 'octet'
    return rf'\[Extension 51\] invalid extension_data: {len(octets)} {unit} after server_share$'


def cases() -> 'Iterator[tuple[tuple[str, str, str], bytes, bytes, bytes, tuple[bytes, ...]]]':
    """Each record, by ``(layout, tail, record)``: the entry, the octets after it, the record, and
    the messages before the hello in it."""
    for layout, (entry, make) in LAYOUTS.items():
        for tail, octets in TAILS.items():
            hello = make(entry + octets)
            records = {
                'alone': ((), ()),
                'a message after it': ((), (ENCRYPTED,)),
                'a message before it': ((ENCRYPTED,), ()),
            }
            for name, (before, after) in records.items():
                yield (layout, tail, name), entry, octets, tls_record(*before, hello, *after), before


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
    def key_shares(message: 'Any') -> 'list[Any]':
        """The ``extension_data`` of each ``key_share`` of the hello ``message`` holds."""
        return [extension.data for extension in message.body.extensions if int(extension.type) == 51]

    def assertReadsTheEntry(self, message: 'Any', entry: bytes, octets: bytes) -> None:  # pylint: disable=invalid-name
        """The hello ``message``'s one ``key_share`` reads ``entry``, keeping ``entry + octets``."""
        from pcapkit.corekit.schema.declared_length import replay_declared
        from pcapkit.protocols.application.ssl.data import KeyShareServerHello

        share, = self.key_shares(message)
        self.assertIsInstance(share, KeyShareServerHello)
        self.assertEqual((int(share.server_share.group), share.server_share.key_exchange),
                         (int.from_bytes(entry[:2], 'big'), entry[4:]))
        self.assertEqual(replay_declared(share), entry + octets)

    def assertStrict(self, proto: 'Any', wire: bytes, pattern: str) -> 'Any':  # pylint: disable=invalid-name
        """``wire`` warns once of ``pattern`` on a parse and a rebuild, both exact, and a construction
        from the parse is refused it."""
        from pcapkit.utilities.exceptions import ProtocolError

        with warned() as messages:
            parsed = proto(wire, len(wire))
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        with warned() as rebuilt:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
            self.assertEqual(proto.from_data(parsed.info.to_dict()).data, wire)
        self.assertEqual(rebuilt, messages * 2)
        with self.assertRaisesRegex(ProtocolError, pattern):
            proto.from_fields(**self.fields(parsed.info))
        return parsed.info

    def assertSilent(self, proto: 'Any', wire: bytes) -> 'Any':  # pylint: disable=invalid-name
        """``wire`` parsed, rebuilt and constructed exactly, silently."""
        with reported() as messages:
            parsed = proto(wire, len(wire))
            self.assertEqual(proto.from_data(parsed.info).data, wire)
            self.assertEqual(proto.from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages, [])
        return parsed.info


class StrictTests(_Case):
    """Unset and under ``wireshark``, the entry reads, the parse warns and a construction is refused."""

    def test_the_entry_reads_and_the_parse_warns(self) -> None:
        from pcapkit.protocols.application.ssl.data import Handshake
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, entry, octets, wire, before in cases():
            for value in STRICT:
                with self.subTest(case=case, mimic=value), mimic(value):
                    info = self.assertStrict(TLS, wire, report(octets))
                    self.assertTrue(all(isinstance(message, Handshake) for message in info.content))
                    self.assertEqual(len(info.content), 1 + ('after' in case[2]) + len(before))
                    self.assertReadsTheEntry(info.content[len(before)], entry, octets)

    @staticmethod
    def hello_message(data: 'Any', *, typed: bool) -> 'Any':
        """A ``ServerHello`` selecting TLS 1.3 with a ``key_share`` of ``data``, as data models, its
        types given as members if ``typed`` and as codes otherwise."""
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Extension, Handshake, ServerHello

        extensions = (Extension(type=ExtensionType(43) if typed else 43, data=b'\x03\x04'),
                      Extension(type=ExtensionType(51) if typed else 51, data=data))
        hello = ServerHello(version=0x0303, random=bytes(range(32, 64)), session_id=b'', cipher_suite=0x1301,
                            compression_method=0, extensions=extensions)
        return Handshake(msg_type=HandshakeType(2) if typed else 2, length=0, body=hello)

    def test_a_construction_by_octets_or_tail_is_refused(self) -> None:
        """A hello built from data models, its types given as members or as codes, with the octets
        in its ``key_share`` or after it as a ``ServerShareTail``, which ``dpkt`` and ``scapy`` build."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.protocols.application.ssl.data import (KeyShareEntry, KeyShareServerHello,
                                                            ServerShareTail)
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        share = KeyShareServerHello(server_share=KeyShareEntry(group=0x1d, key_exchange=X25519[4:]))
        wire = tls_record(server_hello(SELECT, ext(51, X25519 + b'\x01\x02')))
        for typed in (False, True):
            routes = {
                'octets': (self.hello_message(X25519 + b'\x01\x02', typed=typed),),
                'tail': (self.hello_message(share, typed=typed), ServerShareTail(data=b'\x01\x02')),
            }
            for route, content in routes.items():
                fields = {'content_type': ContentType(22) if typed else 22, 'version': 0x0303, 'content': content}
                for value in VALUES:
                    with self.subTest(typed=typed, route=route, mimic=value), mimic(value):
                        if value in STRICT:
                            with warned() as messages, self.assertRaisesRegex(ProtocolError, report(b'\x01\x02')):
                                TLS.from_fields(**fields)
                            self.assertEqual(messages, [])
                            continue
                        with reported() as messages:
                            self.assertEqual(TLS.from_fields(**fields).data, wire)
                        self.assertEqual(messages, [])

    def test_a_segment_reads_on(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for case, entry, octets, wire, before in cases():
            segment = TCP_HEADER + wire + LATER
            for value in STRICT:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with warned() as messages:
                        parsed = TCP(segment, len(segment))
                    self.assertEqual(len(messages), 1, messages)
                    self.assertRegex(messages[0], report(octets))
                    self.assertEqual(len(parsed.protochain), 3)
                    self.assertEqual(parsed.payload.payload.data, LATER)
                    self.assertReadsTheEntry(parsed.payload.info.content[len(before)], entry, octets)
                    with warned() as rebuilt:
                        self.assertEqual(TCP.from_data(parsed.info).data, segment)
                    # the record is rebuilt, then parsed again by the segment carrying it
                    self.assertEqual(rebuilt, messages * 2)

    def test_the_entry_is_checked(self) -> None:
        """An empty key of the entry is reported too, as for an entry alone."""
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = tls_record(server_hello(SELECT, ext(51, b'\x00\x1d' + vec(b'') + b'\x00')))
        with mimic(None), warned() as messages:
            TLS(wire, len(wire))
        self.assertEqual(len(messages), 2, messages)
        self.assertRegex(messages[0], r'\[Extension 51\] invalid key_exchange: empty$')
        self.assertRegex(messages[1], report(b'\x00'))

    def test_a_later_key_share(self) -> None:
        """A later ``key_share`` holding such octets reads from its entry and warns too; under
        ``scapy``, it reads so silently, the octets kept as that ``key_share``'s (#3443)."""
        from pcapkit.corekit.schema.declared_length import replay_declared
        from pcapkit.protocols.application.tls.protocol import TLS

        wire = tls_record(server_hello(SELECT, ext(51, X25519), ext(51, X25519 + b'\x00')))
        for value in STRICT:
            with self.subTest(mimic=value), mimic(value):
                info = self.assertStrict(TLS, wire, report(b'\x00'))
                first, second = self.key_shares(info.content[0])
                self.assertEqual((replay_declared(first), replay_declared(second)), (None, X25519 + b'\x00'))
        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                info = self.assertSilent(TLS, wire)
                hello, = info.content
                self.assertEqual(replay_declared(self.key_shares(hello)[1]), X25519 + b'\x00')


class OtherValueTests(_Case):
    """``dpkt`` reads and builds a TLS record silently, ``scapy`` reads one as #3443 has it, and a DTLS
    record is as unset under every value."""

    def test_dpkt_reads_a_tls_record_silently(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, entry, octets, wire, before in cases():
            with self.subTest(case=case), mimic('dpkt'):
                info = self.assertSilent(TLS, wire)
                self.assertReadsTheEntry(info.content[len(before)], entry, octets)

    def test_scapy_splits_a_tls_record_silently(self) -> None:
        from pcapkit.protocols.application.ssl.data import ServerShareTail
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, _, octets, wire, before in cases():
            with self.subTest(case=case), mimic('scapy'):
                info = self.assertSilent(TLS, wire)
                self.assertEqual(info.content[len(before) + 1], ServerShareTail(data=octets))

    def test_a_dtls_record_is_as_unset(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for layout, (entry, make) in LAYOUTS.items():
            for tail, octets in TAILS.items():
                wire = dtls_record(make(entry + octets))
                for value in VALUES:
                    with self.subTest(layout=layout, tail=tail, mimic=value), mimic(value):
                        info = self.assertStrict(DTLS, wire, report(octets))
                        hello, = info.content
                        self.assertReadsTheEntry(hello, entry, octets)


class QuietRejectionTests(_Case):
    """The whole body's rejected read, before the entry is read, is control flow, as #2514's
    module has it: it installs no hook, and the parse logs only the warning of the octets."""

    def setUp(self) -> None:
        super().setUp()
        # NOTE: Imported before the sentinels go in, since importing pcapkit
        # outside development mode installs tbtrim's hook itself.
        import pcapkit  # pylint: disable=import-outside-toplevel,unused-import
        saved_sys, saved_threading = sys.excepthook, threading.excepthook

        def _restore() -> None:
            sys.excepthook = saved_sys
            threading.excepthook = saved_threading

        self.addCleanup(_restore)

        def _sys_sentinel(*args: 'Any') -> None:
            saved_sys(*args)

        def _threading_sentinel(args: 'Any') -> None:
            saved_threading(args)

        self.sys_sentinel, self.threading_sentinel = _sys_sentinel, _threading_sentinel
        sys.excepthook, threading.excepthook = _sys_sentinel, _threading_sentinel

    def test_the_rejected_read_is_quiet(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities import exceptions
        from pcapkit.utilities.logging import logger

        for case, entry, octets, wire, before in cases():
            for value in ('dpkt', *STRICT):
                with self.subTest(case=case, mimic=value), mimic(value), warned():
                    with capture(logger) as package, capture(exceptions.logger) as module:
                        parsed = TLS(wire, len(wire))
                    self.assertEqual([level for level, _ in package.messages], ['WARNING'] * (value in STRICT))
                    for _, message in package.messages:
                        self.assertRegex(message, report(octets))
                    self.assertEqual(module.messages, [])
                    self.assertIs(sys.excepthook, self.sys_sentinel)
                    self.assertIs(threading.excepthook, self.threading_sentinel)
                    self.assertReadsTheEntry(parsed.info.content[len(before)], entry, octets)


class ControlTests(_Case):
    """The rule reports none of these: no octets after the entry, a ``HelloRetryRequest``'s octets
    after its ``selected_group``, an entry running past the body, and an ``EncryptedExtensions``'
    ``key_share``."""

    def test_the_controls(self) -> None:
        from pcapkit.corekit.schema.declared_length import replay_declared
        from pcapkit.protocols.application.ssl.data import KeyShareServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        controls = {
            'no octets after the entry': server_hello(SELECT, ext(51, X25519)),
            'a HelloRetryRequest': server_hello(SELECT, ext(51, b'\x00\x1d\x00\x00'), random=HRR_RANDOM),
            'an entry past the body': server_hello(SELECT, ext(51, b'\x12\x34\x00\x05\x00')),
            'an EncryptedExtensions': handshake(8, vec(ext(51, X25519 + b'\x00'))),
        }
        rule = re.compile(r'octets? after server_share')
        for name, message in controls.items():
            wire = tls_record(message)
            for value in VALUES:
                if name == 'an EncryptedExtensions' and value == 'scapy':
                    # NOTE: Scapy fails on the placement, which TLS 1.3 does not list (#3528).
                    placed = r'\[Extension 51\] invalid placement: not specified for encrypted_extensions in TLS 1\.3$'
                    with self.subTest(case=name, mimic=value), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, placed):
                        TLS(wire, len(wire))
                    continue
                with self.subTest(case=name, mimic=value), mimic(value), warned() as messages:
                    parsed = TLS(wire, len(wire))
                    self.assertEqual(TLS.from_data(parsed.info).data, wire)
                    shares = self.key_shares(parsed.info.content[0])
                self.assertFalse([message for message in messages if rule.search(message)], messages)
                self.assertEqual([replay_declared(share) for share in shares], [None])
                if name == 'no octets after the entry':
                    self.assertIsInstance(shares[0], KeyShareServerHello)
                    self.assertEqual(messages, [])
                else:
                    self.assertIsInstance(shares[0], bytes)

    def test_a_declared_entry_alone_builds_as_its_fields(self) -> None:
        """A hand-set ``__declared__`` is read again on a construction, as TCP's is (#3519): one of
        the entry alone builds as the share's fields do, and one of another entry is refused."""
        from pcapkit.const.tls.content_type import ContentType
        from pcapkit.corekit.schema.declared_length import keep_declared
        from pcapkit.protocols.application.ssl.data import KeyShareEntry, KeyShareServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        share = KeyShareServerHello(server_share=KeyShareEntry(group=0x1d, key_exchange=X25519[4:]))
        declared = keep_declared(KeyShareServerHello(server_share=share.server_share), X25519)
        other = keep_declared(KeyShareServerHello(server_share=share.server_share), b'\x00\x17' + X25519[2:])
        wire = tls_record(server_hello(SELECT, ext(51, X25519)))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                built = [TLS.from_fields(content_type=ContentType(22), version=0x0303,
                                         content=(StrictTests.hello_message(data, typed=True),)).data
                         for data in (share, declared)]
                with self.assertRaisesRegex(ProtocolError, r'__declared__ 0017\w+ reads server_share as '):
                    TLS.from_fields(content_type=ContentType(22), version=0x0303,
                                    content=(StrictTests.hello_message(other, typed=True),))
            self.assertEqual(built, [wire, wire])
            self.assertEqual([message for message in messages if message.startswith('warned: ')], [])


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDpktTests(unittest.TestCase):
    """dpkt's ``parse_extensions`` keeps each body raw, as the row says."""

    def test_dpkt(self) -> None:
        import dpkt

        for case, entry, octets, wire, before in cases():
            with self.subTest(case=case):
                record = dpkt.ssl.TLSRecord(wire)
                start = sum(map(len, before))
                hello = dpkt.ssl.TLSHandshake(record.data[start:]).data
                self.assertEqual(dict(hello.extensions)[51], entry + octets)


if __name__ == '__main__':
    unittest.main()
