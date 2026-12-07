# -*- coding: utf-8 -*-
"""A DTLS 1.3-only ``ClientHello`` with a non-empty ``legacy_cookie`` warns on a parse and is refused on a construction (#3365).

RFC 9147, section 5.3: "A DTLS 1.3-only client MUST set the legacy_cookie field to zero length."
Section 5.1 says the same of an initial ``ClientHello``. A hello is DTLS 1.3-only when its
``supported_versions`` lists 0xFEFC and no other version; RFC 8701, section 2, makes the GREASE
values no version numbers, so they are passed over. A client that offers DTLS 1.2 too is not
1.3-only, and may echo a DTLS 1.2 ``HelloVerifyRequest``'s cookie (RFC 6347, section 4.2.1).

Wireshark 4.6.10's ``ssl_dissect_hnd_cli_hello`` (``epan/dissectors/packet-tls-utils.c``) reads the
cookie through ``ssl_add_vector(..., 0, 32)`` whatever the version and checks nothing more, so under
``PCAPKIT_MIMIC=wireshark`` a cookie of up to 32 octets is read and built silently, and a longer one,
which it flags, is as unset (#3316). DPKT and Scapy dissect no DTLS, so theirs is as unset. Every
case builds its octets in memory.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): pure-Python handshake checks under a process variable.
__tier__ = 'LATEST'

#: The versions of DTLS 1.0, 1.2 and 1.3 (RFC 9147, section 5.3).
DTLS10, DTLS12, DTLS13 = b'\xfe\xff', b'\xfe\xfd', b'\xfe\xfc'
#: The GREASE values RFC 8701, section 2, reserves for versions, as it lists them.
GREASE = (0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
          0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA)
#: The warning a DTLS 1.3-only hello's non-empty cookie raises.
PATTERN = r': invalid client_hello\.cookie: not empty in a hello offering DTLS 1\.3 alone$'
#: The warning a cookie over 32 octets raises (#3354).
LONGER = r': invalid client_hello\.cookie: longer than 32 octets$'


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


def body(cookie: bytes, versions: 'Optional[bytes]' = DTLS13, *, version: bytes = DTLS12) -> bytes:
    """A ``ClientHello`` body whose ``supported_versions`` lists ``versions``, or that carries none.

    An ``extended_master_secret`` keeps the extensions over the 8 octets a DTLS 1.3 hello's need.

    """
    extensions = b'\x00\x17' + vec(b'', 2)
    if versions is not None:
        extensions = b'\x00\x2b' + vec(vec(versions, 1), 2) + extensions
    return (version + bytes(32) + vec(b'', 1) + vec(cookie, 1) + vec(b'\x13\x01', 2) + vec(b'\x00', 1)
            + vec(extensions, 2))


def record(hello: bytes, *, version: bytes = DTLS12) -> bytes:
    """A DTLS record of epoch 0 and of ``version`` carrying ``hello`` unfragmented."""
    message = b'\x01' + len(hello).to_bytes(3, 'big') + bytes(5) + len(hello).to_bytes(3, 'big') + hello
    return b'\x16' + version + bytes(2) + (1).to_bytes(6, 'big') + vec(message, 2)


def grease(value: int) -> bytes:
    """A GREASE version's octets."""
    return value.to_bytes(2, 'big')


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        return {'content_type': info.content_type, 'version': info.version, 'epoch': info.epoch,
                'sequence_number': info.sequence_number, 'content': info.content}

    def warns(self, wire: bytes, pattern: str = PATTERN) -> None:
        """Parse ``wire`` with one warning, rebuild it exactly with one, and refuse a construction."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.utilities.exceptions import ProtocolError

        with reported() as messages:
            parsed = DTLS(wire, len(wire))
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        self.assertEqual((parsed.data, parsed.info.content[0].body.cookie), (wire, wire[61:61 + wire[60]]))
        with reported() as messages:
            self.assertEqual(DTLS.from_data(parsed.info).data, wire)
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        with self.assertRaisesRegex(ProtocolError, pattern):
            DTLS.from_fields(**self.fields(parsed.info))

    def silent(self, wire: bytes) -> None:
        """Parse ``wire``, rebuild it and construct it again, all exactly and with no warning."""
        from pcapkit.protocols.application.dtls.protocol import DTLS

        with reported() as messages:
            parsed = DTLS(wire, len(wire))
            self.assertEqual(DTLS.from_data(parsed.info).data, wire)
            self.assertEqual(DTLS.from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages, [])
        self.assertEqual(parsed.info.content[0].body.cookie, wire[61:61 + wire[60]])

    @staticmethod
    def build(cookie: bytes, *, offset: int = 0, size: 'Optional[int]' = None) -> bytes:
        """Construct a DTLS 1.3-only hello carrying ``cookie`` from keywords, as a fragment of ``size`` octets at ``offset`` if given."""
        from pcapkit.protocols.application.dtls.data import DTLSHandshake
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import ClientHello

        wire = record(body(b''))
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            decoded = DTLS(wire, len(wire)).info.content[0].body
        hello = ClientHello(version=decoded.version, random=decoded.random, session_id=decoded.session_id,
                            cookie=cookie, cipher_suites=decoded.cipher_suites,
                            compression_methods=decoded.compression_methods, extensions=decoded.extensions)
        length = len(body(cookie))
        fragment = length - offset if size is None else size
        message = DTLSHandshake(msg_type=1, length=length if size else 0, body=hello, message_seq=0,
                                fragment_offset=offset, fragment_length=fragment if size else 0,
                                is_fragmented=bool(size))
        return DTLS.from_fields(content_type=22, version=0xFEFD, epoch=0, sequence_number=1,
                                content=(message,)).data


class ConstantTests(unittest.TestCase):
    """The GREASE values are RFC 8701's."""

    def test_the_grease_versions(self) -> None:
        from pcapkit.protocols.application.ssl.const import _GREASE_VERSIONS

        self.assertEqual(_GREASE_VERSIONS, frozenset(GREASE))


class UnsetTests(_Case):
    """Unset, a DTLS 1.3-only hello's cookie is empty."""

    def test_a_non_empty_cookie(self) -> None:
        for size in (1, 32, 33, 255):
            for version in (DTLS12, DTLS10):
                with self.subTest(size=size, record=version.hex()), mimic(None):
                    self.warns(record(body(bytes(size)), version=version))

    def test_grease_offers_no_version(self) -> None:
        cases = (
            ('GREASE first', grease(0x0A0A) + DTLS13),
            ('GREASE last', DTLS13 + grease(0xFAFA)),
            ('GREASE twice', grease(0x3A3A) + DTLS13 + grease(0xCACA)),
            ('DTLS 1.3 twice', DTLS13 + DTLS13),
        )
        for (name, versions) in cases:
            with self.subTest(case=name), mimic(None):
                self.warns(record(body(b'\x01', versions)))

    def test_one_report_per_cookie(self) -> None:
        """A cookie over 32 octets in a DTLS 1.0 ``client_version`` breaks the 1.3-only rule too, reported once."""
        with mimic(None):
            self.warns(record(body(bytes(33), version=DTLS10)))

    def test_an_empty_cookie(self) -> None:
        for versions in (DTLS13, grease(0x0A0A) + DTLS13):
            with self.subTest(versions=versions.hex()), mimic(None):
                self.silent(record(body(b'', versions)))

    def test_a_client_not_1_3_only(self) -> None:
        cases = (
            ('DTLS 1.3 and 1.2', DTLS13 + DTLS12),
            ('DTLS 1.2 and 1.3', DTLS12 + DTLS13),
            ('DTLS 1.3 and 1.0', DTLS13 + DTLS10),
            ('DTLS 1.3 and an unassigned version', DTLS13 + b'\xfe\xfb'),
            ('DTLS 1.2 alone', DTLS12),
            ('GREASE alone', grease(0x0A0A)),
            ('no supported_versions', None),
        )
        for (name, versions) in cases:
            for size in (1, 255):
                with self.subTest(case=name, size=size), mimic(None):
                    self.silent(record(body(bytes(size), versions)))

    def test_a_dtls_1_0_bound_still_holds(self) -> None:
        with mimic(None):
            self.warns(record(body(bytes(33), DTLS13 + DTLS12, version=DTLS10)), LONGER)

    def test_a_construction_from_keywords(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic(None):
            self.assertEqual(self.build(b''), record(body(b'')))
            for cookie in (b'\x01', bytes(255)):
                with self.subTest(size=len(cookie)), self.assertRaisesRegex(ProtocolError, PATTERN):
                    self.build(cookie)

    def test_a_fragment_from_keywords(self) -> None:
        """A fragment's hello is held to the rule as a whole one is (#3362)."""
        from pcapkit.utilities.exceptions import ProtocolError

        for (offset, size) in ((0, 20), (10, 10)):
            with self.subTest(offset=offset, size=size), mimic(None):
                with self.assertRaisesRegex(ProtocolError, PATTERN):
                    self.build(b'\x01', offset=offset, size=size)


class WiresharkTests(_Case):
    """Under ``wireshark``, a cookie of up to 32 octets reads silently, and a longer one is as unset."""

    def test_up_to_32_octets(self) -> None:
        for size in (1, 32):
            for version in (DTLS12, DTLS10):
                with self.subTest(size=size, record=version.hex()), mimic('wireshark'):
                    self.silent(record(body(bytes(size)), version=version))

    def test_over_32_octets(self) -> None:
        for size in (33, 255):
            with self.subTest(size=size), mimic('wireshark'):
                self.warns(record(body(bytes(size))))

    def test_a_construction_from_keywords(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('wireshark'):
            with reported() as messages:
                self.assertEqual(self.build(b'\x01'), record(body(b'\x01')))
            self.assertEqual(messages, [])
            with self.assertRaisesRegex(ProtocolError, PATTERN):
                self.build(bytes(33))


class DPKTScapyTests(_Case):
    """Neither DPKT nor Scapy dissects DTLS, so each is as unset."""

    def test_as_unset(self) -> None:
        for value in ('dpkt', 'scapy'):
            for size in (1, 33):
                with self.subTest(mimic=value, size=size), mimic(value):
                    self.warns(record(body(bytes(size))))
            with self.subTest(mimic=value, size=0), mimic(value):
                self.silent(record(body(b'')))


if __name__ == '__main__':
    unittest.main()
