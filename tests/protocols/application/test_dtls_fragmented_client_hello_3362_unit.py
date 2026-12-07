# -*- coding: utf-8 -*-
"""A fragmented DTLS ``ClientHello`` built from its fields is held to the hello's construction rules (#3362).

RFC 6347, section 4.2.3, splits a handshake message into fragments, each carrying a range of the
message's octets under the message's own ``length``; a parse keeps a fragment's body as those octets,
as there is no whole hello to read until reassembly. A ``ClientHello`` made into a fragment from its
decoded fields is whole, though, so a construction holds it to every rule a whole hello is held to:
RFC 9846, section 4.2.2's ``legacy_session_id<0..32>``, ``cipher_suites<2..2^16-2>`` of 2-octet
suites and ``legacy_compression_methods<1..2^8-1>``, RFC 4347, section 4.2.1's DTLS 1.0
``cookie<0..32>`` (#3354), RFC 9147, section 5.3's ``extensions<8..2^16-1>`` in a hello offering DTLS
1.3, and its extensions' rules, as a body its RFC defines empty (#3357). Each value of
``PCAPKIT_MIMIC`` treats the fragment as it treats the whole hello: Wireshark 4.6.10's
``ssl_dissect_hnd_cli_hello`` reads a session ID of any length and bounds the cookie by 32 octets
whatever the version, and DPKT and Scapy dissect no DTLS. Every case builds its octets in memory.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): pure-Python handshake checks under a process variable.
__tier__ = 'LATEST'

#: The ``client_version`` of DTLS 1.0 and of DTLS 1.2, which DTLS 1.3 keeps as its ``legacy_version``.
DTLS10, DTLS12 = b'\xfe\xff', b'\xfe\xfd'
#: A ``supported_versions`` offering DTLS 1.3 alone: 7 octets, under the 8 its hello's list needs.
DTLS13_VERSIONS = b'\x00\x2b\x00\x03\x02\xfe\xfc'
#: The mimic values, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')
#: The ``(fragment_offset, fragment_length)`` of a first, a middle and a last fragment, the last
#: taking the rest of the message.
RANGES = ((0, 20), (10, 10), (20, None))


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


def vec(data: bytes, width: int) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def empty_types() -> 'list[int]':
    """The extension types whose schema's RFC structure in a ``ClientHello`` is ``Empty`` (#3357)."""
    from pcapkit.const.tls.handshake_type import HandshakeType
    from pcapkit.protocols.application.ssl.schema import Empty, Extension

    return sorted(int(code) for code, schema in Extension.registry.items()
                  if getattr(schema, '__structure__', None) is not None
                  and schema.__structure__.rfc.get(int(HandshakeType.client_hello)) is Empty)


def hello(*, version: bytes = DTLS12, session_id: bytes = b'', cookie: bytes = b'', suites: bytes = b'\x13\x01',
          methods: bytes = b'\x00', extensions: 'Optional[bytes]' = None) -> bytes:
    """A DTLS ``ClientHello`` body."""
    body = version + bytes(32) + vec(session_id, 1) + vec(cookie, 1) + vec(suites, 2) + vec(methods, 1)
    return body if extensions is None else body + vec(extensions, 2)


def record(body: bytes, offset: int = 0, size: 'Optional[int]' = None) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying ``body``'s fragment at ``offset`` of ``size`` octets, the rest if not given."""
    part = body[offset:] if size is None else body[offset:offset + size]
    message = (b'\x01' + len(body).to_bytes(3, 'big') + bytes(2) + offset.to_bytes(3, 'big')
               + len(part).to_bytes(3, 'big') + part)
    return b'\x16' + DTLS12 + bytes(2) + (1).to_bytes(6, 'big') + vec(message, 2)


def cases() -> 'list[tuple[str, bytes, str, dict[Optional[str], str]]]':
    """Each hello: its name, its body, the rule it breaks, and what each mimic value does with a whole one.

    ``refuse`` refuses a construction, ``warn`` warns of it once and builds, and ``silent`` builds.

    """
    unset = {None: 'refuse', 'wireshark': 'refuse', 'dpkt': 'refuse', 'scapy': 'refuse'}
    found = [
        ('session_id over 32 octets', hello(session_id=bytes(40)),
         r'invalid client_hello\.session_id: longer than 32 octets', {**unset, 'wireshark': 'silent'}),
        ('empty cipher_suites', hello(suites=b''), r'invalid client_hello\.cipher_suites: empty', unset),
        ('odd cipher_suites', hello(suites=b'\x13\x01\x13'),
         r'invalid client_hello\.cipher_suites: an odd number of octets', unset),
        ('empty compression_methods', hello(methods=b''),
         r'invalid client_hello\.compression_methods: empty', unset),
        ('DTLS 1.0 cookie over 32 octets', hello(version=DTLS10, cookie=bytes(33)),
         r'invalid client_hello\.cookie: longer than 32 octets', unset),
        ('DTLS 1.2 cookie over 32 octets', hello(cookie=bytes(33)),
         r'invalid client_hello\.cookie: longer than 32 octets',
         {None: 'silent', 'wireshark': 'warn', 'dpkt': 'silent', 'scapy': 'silent'}),
        ('DTLS 1.3 extensions under 8 octets', hello(extensions=DTLS13_VERSIONS),
         r'invalid client_hello\.extensions: shorter than 8 octets', {**unset, 'wireshark': 'silent'}),
    ]
    for code in empty_types():
        found.append((f'extension {code} holding octets', hello(extensions=code.to_bytes(2, 'big') + vec(b'\x00', 2)),
                      rf'\[Extension {code}\] invalid extension_data: not empty', unset))
    return found


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def decode(body: bytes) -> 'Any':
        """The ``ClientHello`` a whole record of ``body`` decodes to, its warnings dropped."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        wire = record(body)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = DTLS(wire, len(wire))
        return parsed.info.content[0].body

    @staticmethod
    def construct(message: 'Any') -> 'Callable[[], bytes]':
        """A construction of a record carrying ``message``."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        return lambda: DTLS.from_fields(content_type=22, version=0xFEFD, epoch=0, sequence_number=1,
                                        content=(message,)).data

    def outcome(self, build: 'Callable[[], bytes]') -> 'tuple[Optional[str], list[str], Optional[bytes]]':
        """The refusal, the warnings and the octets of ``build()``."""
        from pcapkit.utilities.exceptions import ProtocolError

        refusal = data = None
        with reported() as messages:
            try:
                data = build()
            except ProtocolError as error:
                refusal = str(error)
        return refusal, messages, data

    def check(self, expected: str, rule: str, result: 'tuple[Optional[str], list[str], Optional[bytes]]',
              wire: bytes) -> None:
        """Check ``result`` is ``expected`` of ``rule``, built as ``wire`` unless refused."""
        refusal, messages, data = result
        pattern = rf': {rule}$'
        if expected == 'refuse':
            self.assertIsNotNone(refusal, 'built')
            self.assertRegex(refusal, pattern)
            return
        self.assertIsNone(refusal)
        self.assertEqual(data, wire)
        self.assertEqual(len(messages), int(expected == 'warn'), messages)
        for message in messages:
            self.assertRegex(message, pattern)

    def fragments(self, value: 'Optional[str]') -> None:
        """Construct each hello whole and in fragments from its decoded fields, each as the whole one."""
        from pcapkit.protocols.application.dtls.data import DTLSHandshake

        for (name, body, rule, outcomes) in cases():
            with mimic(value):
                decoded = self.decode(body)
            whole = DTLSHandshake(msg_type=1, length=0, body=decoded, message_seq=0, fragment_offset=0,
                                  fragment_length=0, is_fragmented=False)
            with self.subTest(case=name, mimic=value, fragment=None), mimic(value):
                self.check(outcomes[value], rule, self.outcome(self.construct(whole)), record(body))
            for (offset, size) in RANGES:
                length = len(body) - offset if size is None else size
                message = DTLSHandshake(msg_type=1, length=len(body), body=decoded, message_seq=0,
                                        fragment_offset=offset, fragment_length=length, is_fragmented=True)
                with self.subTest(case=name, mimic=value, fragment=(offset, length)), mimic(value):
                    self.check(outcomes[value], rule, self.outcome(self.construct(message)),
                               record(body, offset, length))

    def octets(self, value: 'Optional[str]') -> None:
        """Parse each hello's fragments silently, as octets, and rebuild and construct them from that exactly."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for (name, body, _, _) in cases():
            for (offset, size) in RANGES:
                wire = record(body, offset, size)
                with self.subTest(case=name, mimic=value, fragment=(offset, size)), mimic(value):
                    with reported() as messages:
                        parsed = DTLS(wire, len(wire))
                        rebuilt = DTLS.from_data(parsed.info).data
                        built = self.construct(parsed.info.content[0])()
                    self.assertEqual(messages, [])
                    self.assertEqual((parsed.data, rebuilt, built), (wire, wire, wire))
                    self.assertEqual(parsed.info.content[0].body, wire[25:])


class UnsetTests(_Case):
    """Unset, a fragment's hello is held to every rule a whole one is."""

    def test_the_cases_cover_the_named_types(self) -> None:
        self.assertLessEqual({18, 23, 42, 49}, set(empty_types()))

    def test_a_fragment_from_decoded_fields(self) -> None:
        self.fragments(None)

    def test_a_parsed_fragment_stays_octets(self) -> None:
        self.octets(None)

    def test_the_issue_reproduction(self) -> None:
        """A 40-octet ``session_id``, a first fragment of all but 10 octets."""
        from pcapkit.protocols.application.dtls.data import DTLSHandshake
        from pcapkit.utilities.exceptions import ProtocolError

        body = hello(session_id=bytes(40))
        decoded = self.decode(body)
        message = DTLSHandshake(msg_type=1, length=len(body), body=decoded, message_seq=0, fragment_offset=0,
                                fragment_length=len(body) - 10, is_fragmented=True)
        with mimic(None), self.assertRaisesRegex(ProtocolError, r'^DTLS: invalid client_hello\.session_id: '
                                                                r'longer than 32 octets$'):
            self.construct(message)()

    def test_the_written_header_decides(self) -> None:
        """A fragment the header writes whole is held once, by its parse; one written as a fragment, by its make."""
        from pcapkit.protocols.application.dtls.data import DTLSHandshake

        body, rule = hello(session_id=bytes(40)), r'invalid client_hello\.session_id: longer than 32 octets'
        decoded = self.decode(body)
        whole = DTLSHandshake(msg_type=1, length=len(body), body=decoded, message_seq=0, fragment_offset=0,
                              fragment_length=len(body), is_fragmented=True)
        with mimic(None):
            refusal, messages, _ = self.outcome(self.construct(whole))
        self.assertEqual(messages, [])
        self.assertRegex(refusal or '', rf'^DTLS 1\.2: {rule}$')

        cookie = hello(cookie=bytes(33))
        whole = DTLSHandshake(msg_type=1, length=len(cookie), body=self.decode(cookie), message_seq=0,
                              fragment_offset=0, fragment_length=len(cookie), is_fragmented=True)
        with mimic('wireshark'):
            self.check('warn', r'invalid client_hello\.cookie: longer than 32 octets',
                       self.outcome(self.construct(whole)), record(cookie))

        unflagged = DTLSHandshake(msg_type=1, length=0, body=decoded, message_seq=0, fragment_offset=1,
                                  fragment_length=0, is_fragmented=False)
        with mimic(None):
            refusal, _, _ = self.outcome(self.construct(unflagged))
        self.assertRegex(refusal or '', rf'^DTLS: {rule}$')

    def test_a_rebuild_is_never_refused(self) -> None:
        """A fragment of decoded fields rebuilt from its data builds, exactly (#3234)."""
        from pcapkit.protocols.application.dtls.data import DTLS as Data_DTLS
        from pcapkit.protocols.application.dtls.data import DTLSHandshake
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for (name, body, _, _) in cases():
            message = DTLSHandshake(msg_type=1, length=len(body), body=self.decode(body), message_seq=0,
                                    fragment_offset=0, fragment_length=20, is_fragmented=True)
            data = Data_DTLS(content_type=22, version=0xFEFD, epoch=0, sequence_number=1, length=0,
                             content=(message,))
            with self.subTest(case=name), mimic(None), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertEqual(DTLS.from_data(data).data, record(body, 0, 20))


class WiresharkTests(_Case):
    """Under ``wireshark``, a fragment's hello is held as Wireshark holds a whole one."""

    def test_a_fragment_from_decoded_fields(self) -> None:
        self.fragments('wireshark')

    def test_a_parsed_fragment_stays_octets(self) -> None:
        self.octets('wireshark')


class DPKTScapyTests(_Case):
    """Neither DPKT nor Scapy dissects DTLS, so each is as unset."""

    def test_a_fragment_from_decoded_fields(self) -> None:
        for value in ('dpkt', 'scapy'):
            self.fragments(value)

    def test_a_parsed_fragment_stays_octets(self) -> None:
        for value in ('dpkt', 'scapy'):
            self.octets(value)


if __name__ == '__main__':
    unittest.main()
