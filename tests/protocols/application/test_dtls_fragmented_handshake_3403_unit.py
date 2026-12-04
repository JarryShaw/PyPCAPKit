# -*- coding: utf-8 -*-
"""Every fragmented DTLS handshake message built from its fields is held to the whole message's
construction rules (#3403), as #3362 has it for a ``ClientHello``.

RFC 6347, section 4.2.3, and RFC 9147, section 5.5, split a handshake message into fragments, each
carrying a range of the message's octets under the message's own ``length``; a parse keeps a
fragment's body as those octets, as there is no whole message to read until reassembly. A message
made into a fragment from its decoded fields is whole, though, so a construction reads it as a whole
message of its ``msg_type`` is read. The types a whole message decodes are ``ClientHello``,
``ServerHello``, a ``HelloRetryRequest`` among them, and ``EncryptedExtensions`` (RFC 9846, sections
4.2.2, 4.2.3 and 4.4.1); every other body stays octets, whole or not. Each value of
``PCAPKIT_MIMIC`` treats a fragment as it treats the whole message: Wireshark 4.6.10's
``dissect_dtls_handshake`` (``epan/dissectors/packet-dtls.c``) skips a fragment until it is
reassembled and dissects the whole message, and DPKT and Scapy dissect no DTLS. Every case builds its
octets in memory.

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

#: Handshake message codes (RFC 9846, section 4).
CH, SH, EE = 1, 2, 8
#: The types whose whole message decodes to fields; ``ClientHello``'s cases are #3362's.
DECODED = {CH, SH, EE}
#: The record version and a ``ServerHello``'s ``legacy_version``, DTLS 1.2's.
DTLS12 = b'\xfe\xfd'
#: A ``HelloRetryRequest``'s ``random``, SHA-256 of ``HelloRetryRequest`` (RFC 9846, section 4.2.3).
HRR = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')
#: The mimic values, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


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


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body, 2)


#: A ``supported_versions`` selecting DTLS 1.3, as a ``ServerHello`` or ``HelloRetryRequest`` carries it.
DTLS13 = ext(43, b'\xfe\xfc')


def server_hello(*, session_id: bytes = b'', random: bytes = bytes(32), extensions: 'Optional[bytes]' = None) -> bytes:
    """A DTLS ``ServerHello`` body, a ``HelloRetryRequest``'s for :data:`HRR`."""
    body = DTLS12 + random + vec(session_id, 1) + b'\x13\x01\x00'
    return body if extensions is None else body + vec(extensions, 2)


def ech_config(*, key: bytes = b'k', suites: bytes = b'\x00\x01\x00\x01') -> bytes:
    """An ``ECHConfig`` of version 0xFE0D with ``key`` and ``suites`` (RFC 9849, section 4)."""
    contents = b'\x01\x00\x20' + vec(key, 2) + vec(suites, 2) + b'\x00' + vec(b'n', 1) + vec(b'', 2)
    return b'\xfe\x0d' + vec(contents, 2)


def encrypted_extensions(extensions: bytes) -> bytes:
    """An ``EncryptedExtensions`` body."""
    return vec(extensions, 2)


def record(msg_type: int, body: bytes, offset: int = 0, size: 'Optional[int]' = None) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying ``body`` at ``offset``, ``size`` octets of it or the rest."""
    part = body[offset:] if size is None else body[offset:offset + size]
    message = (bytes([msg_type]) + len(body).to_bytes(3, 'big') + bytes(2) + offset.to_bytes(3, 'big')
               + len(part).to_bytes(3, 'big') + part)
    return b'\x16' + DTLS12 + bytes(2) + (1).to_bytes(6, 'big') + vec(message, 2)


def ranges(body: bytes) -> 'list[tuple[int, int]]':
    """The ``(fragment_offset, fragment_length)`` of a first, a middle and a last fragment of ``body``."""
    half = len(body) // 2
    return [(0, half), (half // 2, half), (half, len(body) - half)]


def empty_types(msg_type: int) -> 'list[int]':
    """The extension types whose schema's RFC structure in ``msg_type`` is ``Empty`` (#3395)."""
    from pcapkit.protocols.application.ssl.schema import Empty, Extension

    return sorted(int(code) for code, schema in Extension.registry.items()
                  if getattr(schema, '__structure__', None) is not None
                  and schema.__structure__.rfc.get(msg_type) is Empty)


def cases() -> 'list[tuple[str, int, bytes, str, dict[Optional[str], str]]]':
    """Each message: its name, type and body, the rule it breaks, and what each mimic value does with a whole one.

    ``refuse`` refuses a construction and ``silent`` builds.

    """
    unset = {None: 'refuse', 'wireshark': 'refuse', 'dpkt': 'refuse', 'scapy': 'refuse'}
    silent = {**unset, 'wireshark': 'silent'}
    found = [
        ('ServerHello session_id over 32 octets', SH, server_hello(session_id=bytes(40)),
         r'invalid server_hello\.session_id: longer than 32 octets', silent),
        ('ServerHello empty ec_point_format_list', SH, server_hello(extensions=ext(11, vec(b'', 1))),
         r'\[Extension 11\] invalid ec_point_format_list: empty', silent),
        ('ServerHello empty key_exchange', SH, server_hello(extensions=DTLS13 + ext(51, b'\x00\x1d' + vec(b'', 2))),
         r'\[Extension 51\] invalid key_exchange: empty', unset),
        ('HelloRetryRequest session_id over 32 octets', SH,
         server_hello(session_id=bytes(40), random=HRR, extensions=DTLS13),
         r'invalid server_hello\.session_id: longer than 32 octets', silent),
        ('HelloRetryRequest empty cookie', SH, server_hello(random=HRR, extensions=DTLS13 + ext(44, vec(b'', 2))),
         r'\[Extension 44\] invalid cookie: empty', unset),
        ('EncryptedExtensions ECHConfig cipher_suites of 2 octets', EE,
         encrypted_extensions(ext(0xFE0D, vec(ech_config(suites=b'\x00\x01'), 2))),
         r'\[Extension 65037\] invalid cipher_suites: shorter than 4 octets', unset),
        ('EncryptedExtensions empty HpkePublicKey', EE,
         encrypted_extensions(ext(0xFE0D, vec(ech_config(key=b''), 2))),
         r'\[Extension 65037\] invalid HpkePublicKey: empty', silent),
        ('EncryptedExtensions empty named_group_list', EE, encrypted_extensions(ext(10, vec(b'', 2))),
         r'\[Extension 10\] invalid named_group_list: empty', unset),
    ]
    for (msg_type, name, build) in ((SH, 'ServerHello', lambda data: server_hello(extensions=data)),
                                    (EE, 'EncryptedExtensions', encrypted_extensions)):
        for code in empty_types(msg_type):
            found.append((f'{name} extension {code} holding octets', msg_type, build(ext(code, b'\x00')),
                          rf'\[Extension {code}\] invalid extension_data: not empty', unset))
    return found


#: Bodies of each decoded type, breaking a rule and breaking none, for :meth:`_Case.parity`.
BODIES = (
    ('ClientHello session_id over 32 octets',
     DTLS12 + bytes(32) + vec(bytes(40), 1) + vec(b'', 1) + vec(b'\x13\x01', 2) + vec(b'\x00', 1), CH),
    ('ClientHello', DTLS12 + bytes(32) + vec(b'', 1) + vec(b'', 1) + vec(b'\x13\x01', 2) + vec(b'\x00', 1), CH),
    ('ServerHello session_id over 32 octets', server_hello(session_id=bytes(40)), SH),
    ('ServerHello', server_hello(), SH),
    ('EncryptedExtensions ECHConfig cipher_suites of 2 octets',
     encrypted_extensions(ext(0xFE0D, vec(ech_config(suites=b'\x00\x01'), 2))), EE),
    ('EncryptedExtensions', encrypted_extensions(ext(0xFE0D, vec(ech_config(), 2))), EE),
)


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def decode(msg_type: int, body: bytes) -> 'Any':
        """The fields a whole record of ``body`` decodes to, its warnings dropped."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        wire = record(msg_type, body)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = DTLS(wire, len(wire))
        return parsed.info.content[0].body

    @staticmethod
    def message(msg_type: int, body: 'Any', length: int, fragment: 'Optional[tuple[int, int]]') -> 'Any':
        """A message of ``body``, whole for no ``fragment``, else that ``(fragment_offset, fragment_length)``."""
        from pcapkit.protocols.application.dtls.data import DTLSHandshake

        if fragment is None:
            return DTLSHandshake(msg_type=msg_type, length=0, body=body, message_seq=0, fragment_offset=0,
                                 fragment_length=0, is_fragmented=False)
        return DTLSHandshake(msg_type=msg_type, length=length, body=body, message_seq=0,
                             fragment_offset=fragment[0], fragment_length=fragment[1], is_fragmented=True)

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
        """Check ``result`` is ``expected`` of ``rule``, built silently as ``wire`` unless refused."""
        refusal, messages, data = result
        if expected == 'refuse':
            self.assertIsNotNone(refusal, 'built')
            self.assertRegex(refusal, rf': {rule}$')
            return
        self.assertIsNone(refusal)
        self.assertEqual((data, messages), (wire, []))

    def fragments(self, value: 'Optional[str]') -> None:
        """Construct each message whole and in fragments from its decoded fields, each as the whole one."""
        for (name, msg_type, body, rule, outcomes) in cases():
            with mimic(value):
                decoded = self.decode(msg_type, body)
            whole = self.message(msg_type, decoded, len(body), None)
            with self.subTest(case=name, mimic=value, fragment=None), mimic(value):
                self.check(outcomes[value], rule, self.outcome(self.construct(whole)), record(msg_type, body))
            for (offset, size) in ranges(body):
                message = self.message(msg_type, decoded, len(body), (offset, size))
                with self.subTest(case=name, mimic=value, fragment=(offset, size)), mimic(value):
                    self.check(outcomes[value], rule, self.outcome(self.construct(message)),
                               record(msg_type, body, offset, size))

    def octets(self, value: 'Optional[str]') -> None:
        """Parse each message's fragments silently, as octets, and rebuild and construct them from that exactly."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for (name, msg_type, body, _, _) in cases():
            for (offset, size) in ranges(body):
                wire = record(msg_type, body, offset, size)
                with self.subTest(case=name, mimic=value, fragment=(offset, size)), mimic(value):
                    with reported() as messages:
                        parsed = DTLS(wire, len(wire))
                        rebuilt = DTLS.from_data(parsed.info).data
                        built = self.construct(parsed.info.content[0])()
                    self.assertEqual(messages, [])
                    self.assertEqual((parsed.data, rebuilt, built), (wire, wire, wire))
                    self.assertEqual(parsed.info.content[0].body, wire[25:])

    def parity(self, value: 'Optional[str]') -> None:
        """Under every message type, a first fragment of each decoded body fares as its whole message does."""
        from pcapkit.const.tls.handshake_type import HandshakeType

        def bare(result: 'tuple[Optional[str], list[str], Optional[bytes]]') -> 'tuple[Any, ...]':
            """The refusal and warnings past their alias, which names the version only once a record is read."""
            refusal, messages, _ = result
            return (None if refusal is None else refusal.split(': ', 1)[1],
                    [message.split(': ', 1)[1] for message in messages])

        for (name, body, kind) in BODIES:
            with mimic(value):
                decoded = self.decode(kind, body)
            fragment = ranges(body)[0]
            for msg_type in HandshakeType:
                with self.subTest(body=name, msg_type=msg_type, mimic=value), mimic(value):
                    whole = self.outcome(self.construct(self.message(msg_type, decoded, len(body), None)))
                    result = self.outcome(self.construct(self.message(msg_type, decoded, len(body), fragment)))
                    self.assertEqual(bare(result), bare(whole))
                    if result[0] is None:
                        self.assertEqual(result[2], record(int(msg_type), body, *fragment))


class UnsetTests(_Case):
    """Unset, a fragment is held to every rule its whole message is."""

    def test_the_decoded_types(self) -> None:
        """Only a whole message of a type in :data:`DECODED` reads its body, so a lone octet is refused there alone."""
        from pcapkit.const.tls.handshake_type import HandshakeType

        refused = set()
        for msg_type in HandshakeType:
            refusal, _, data = self.outcome(self.construct(self.message(msg_type, b'\x00', 1, None)))
            if refusal is not None:
                refused.add(int(msg_type))
            else:
                self.assertEqual(data, record(int(msg_type), b'\x00'))
        self.assertEqual(refused, DECODED)

    def test_the_cases_cover_the_named_types(self) -> None:
        self.assertLessEqual({0, 5, 23}, set(empty_types(SH)))
        self.assertLessEqual({0, 42}, set(empty_types(EE)))

    def test_a_fragment_from_decoded_fields(self) -> None:
        self.fragments(None)

    def test_a_parsed_fragment_stays_octets(self) -> None:
        self.octets(None)

    def test_every_type_as_its_whole_message(self) -> None:
        self.parity(None)

    def test_the_issue_reproduction(self) -> None:
        """A 40-octet ``session_id`` in a ``ServerHello``, and 2 octets of ``cipher_suites`` in an ECHConfig."""
        from pcapkit.utilities.exceptions import ProtocolError

        for (msg_type, body, rule, values) in (
            (SH, server_hello(session_id=bytes(40)), r'invalid server_hello\.session_id: longer than 32 octets',
             (None,)),
            (EE, encrypted_extensions(ext(0xFE0D, vec(ech_config(suites=b'\x00\x01'), 2))),
             r'\[Extension 65037\] invalid cipher_suites: shorter than 4 octets', (None, 'wireshark')),
        ):
            for value in values:
                with mimic(value):
                    decoded = self.decode(msg_type, body)
                message = self.message(msg_type, decoded, len(body), (0, len(body) - 3))
                with self.subTest(msg_type=msg_type, mimic=value), mimic(value), \
                        self.assertRaisesRegex(ProtocolError, rf'^DTLS: {rule}$'):
                    self.construct(message)()

    def test_a_rebuild_is_never_refused(self) -> None:
        """A fragment of decoded fields rebuilt from its data builds, exactly (#3234)."""
        from pcapkit.protocols.application.dtls.data import DTLS as Data_DTLS
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for (name, msg_type, body, _, _) in cases():
            fragment = ranges(body)[0]
            data = Data_DTLS(content_type=22, version=0xFEFD, epoch=0, sequence_number=1, length=0,
                             content=(self.message(msg_type, self.decode(msg_type, body), len(body), fragment),))
            with self.subTest(case=name), mimic(None), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertEqual(DTLS.from_data(data).data, record(msg_type, body, *fragment))


class WiresharkTests(_Case):
    """Under ``wireshark``, a fragment is held as Wireshark holds its reassembled message."""

    def test_a_fragment_from_decoded_fields(self) -> None:
        self.fragments('wireshark')

    def test_a_parsed_fragment_stays_octets(self) -> None:
        self.octets('wireshark')

    def test_every_type_as_its_whole_message(self) -> None:
        self.parity('wireshark')


class DPKTScapyTests(_Case):
    """Neither DPKT nor Scapy dissects DTLS, so each is as unset."""

    def test_a_fragment_from_decoded_fields(self) -> None:
        for value in ('dpkt', 'scapy'):
            self.fragments(value)

    def test_a_parsed_fragment_stays_octets(self) -> None:
        for value in ('dpkt', 'scapy'):
            self.octets(value)

    def test_every_type_as_its_whole_message(self) -> None:
        for value in ('dpkt', 'scapy'):
            self.parity(value)


if __name__ == '__main__':
    unittest.main()
