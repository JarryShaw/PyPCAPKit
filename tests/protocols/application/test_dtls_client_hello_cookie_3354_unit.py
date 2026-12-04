# -*- coding: utf-8 -*-
"""A DTLS 1.0 ``ClientHello`` cookie over 32 octets warns on a parse and is refused on a construction (#3354).

RFC 4347, section 4.2.1, gives DTLS 1.0's ``ClientHello`` an ``opaque cookie<0..32>``; RFC 6347,
section 4.2.1, widens DTLS 1.2's to ``opaque cookie<0..2^8-1>``, noting "The limit remains 32 for
previous versions of DTLS", and RFC 9147, section 5.3, keeps DTLS 1.3's ``legacy_cookie`` so, for a
client that offers DTLS 1.2 too (#3365). The hello's ``client_version`` picks the bound, since
RFC 9147, section 4, lets a later version's first ``ClientHello`` carry DTLS 1.0's record version.

Wireshark 4.6.10's ``ssl_dissect_hnd_cli_hello`` (``epan/dissectors/packet-tls-utils.c``) reads
the cookie through ``ssl_add_vector(..., 0, 32)`` whatever the version, which flags a longer one
and reads on. So under ``PCAPKIT_MIMIC=wireshark`` a DTLS 1.0 one is as unset (#3316), and a later
version's, which its RFC allows, warns on a parse and a construction but is built. DPKT and Scapy
dissect no DTLS, so theirs is as unset. Every case builds its octets in memory.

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

#: The ``client_version`` of DTLS 1.0 and of DTLS 1.2, which DTLS 1.3 keeps as its ``legacy_version``.
DTLS10, DTLS12 = b'\xfe\xff', b'\xfe\xfd'
#: The warning a cookie over 32 octets raises.
PATTERN = r': invalid client_hello\.cookie: longer than 32 octets$'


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


def hello(cookie: bytes, *, version: bytes = DTLS10, record: 'Optional[bytes]' = None, dtls13: bool = False) -> bytes:
    """A DTLS record of epoch 0 carrying one ``ClientHello``, offering DTLS 1.3 and 1.2 if ``dtls13``.

    The record's version is ``record``, or ``version`` if not given.

    """
    body = version + bytes(32) + vec(b'', 1) + vec(cookie, 1) + vec(b'\x13\x01', 2) + vec(b'\x00', 1)
    if dtls13:
        body += vec(b'\x00\x2b' + vec(vec(b'\xfe\xfc\xfe\xfd', 1), 2) + b'\x00\x17' + vec(b'', 2), 2)
    message = b'\x01' + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body
    return b'\x16' + (record or version) + bytes(2) + (1).to_bytes(6, 'big') + vec(message, 2)


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        return {'content_type': info.content_type, 'version': info.version, 'epoch': info.epoch,
                'sequence_number': info.sequence_number, 'content': info.content}

    def warns(self, wire: bytes) -> None:
        """Parse ``wire`` with one warning, rebuild it exactly with one, and refuse a construction."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.utilities.exceptions import ProtocolError

        with reported() as messages:
            parsed = DTLS(wire, len(wire))
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], PATTERN)
        self.assertEqual((parsed.data, parsed.info.content[0].body.cookie), (wire, wire[61:61 + wire[60]]))
        with reported() as messages:
            self.assertEqual(DTLS.from_data(parsed.info).data, wire)
        self.assertEqual(len(messages), 1, messages)
        with self.assertRaisesRegex(ProtocolError, PATTERN):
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


class UnsetTests(_Case):
    """Unset, the bound is DTLS 1.0's alone."""

    def test_a_dtls_1_0_cookie_over_32_octets(self) -> None:
        for (size, record) in ((33, None), (255, None), (33, DTLS12)):
            with self.subTest(size=size, record=record), mimic(None):
                self.warns(hello(bytes(size), record=record))

    def test_a_dtls_1_0_cookie_of_32_octets(self) -> None:
        with mimic(None):
            self.silent(hello(bytes(32)))

    def test_a_later_version_allows_255_octets(self) -> None:
        cases = (
            ('DTLS 1.2', hello(bytes(255), version=DTLS12)),
            ('DTLS 1.2 in a DTLS 1.0 record', hello(bytes(33), version=DTLS12, record=DTLS10)),
            ('DTLS 1.3', hello(bytes(255), version=DTLS12, dtls13=True)),
        )
        for (name, wire) in cases:
            with self.subTest(case=name), mimic(None):
                self.silent(wire)

    def test_a_construction_from_keywords(self) -> None:
        from pcapkit.protocols.application.dtls.data import DTLSHandshake
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.ssl.data import ClientHello
        from pcapkit.utilities.exceptions import ProtocolError

        def build(version: int, cookie: bytes) -> bytes:
            body = ClientHello(version=version, random=bytes(32), session_id=b'', cookie=cookie,
                               cipher_suites=(0x1301,), compression_methods=(0,), extensions=None)
            message = DTLSHandshake(msg_type=1, length=0, body=body, message_seq=0, fragment_offset=0,
                                    fragment_length=0, is_fragmented=False)
            return DTLS.from_fields(content_type=22, content=(message,)).data

        with mimic(None):
            with self.assertRaisesRegex(ProtocolError, PATTERN):
                build(0xFEFF, bytes(33))
            self.assertEqual(build(0xFEFF, bytes(32))[60:93], vec(bytes(32), 1))
            self.assertEqual(build(0xFEFD, bytes(255))[60:316], vec(bytes(255), 1))


class WiresharkTests(_Case):
    """Under ``wireshark``, every DTLS version's cookie over 32 octets warns."""

    def test_a_dtls_1_0_one_is_as_unset(self) -> None:
        for size in (33, 255):
            with self.subTest(size=size), mimic('wireshark'):
                self.warns(hello(bytes(size)))

    def test_a_later_version_warns_but_builds(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        cases = (
            ('DTLS 1.2', hello(bytes(33), version=DTLS12)),
            ('DTLS 1.2 of 255 octets', hello(bytes(255), version=DTLS12)),
            ('DTLS 1.2 in a DTLS 1.0 record', hello(bytes(33), version=DTLS12, record=DTLS10)),
            ('DTLS 1.3', hello(bytes(33), version=DTLS12, dtls13=True)),
        )
        for (name, wire) in cases:
            with self.subTest(case=name), mimic('wireshark'):
                with reported() as messages:
                    parsed = DTLS(wire, len(wire))
                    rebuilt = DTLS.from_data(parsed.info)
                    built = DTLS.from_fields(**self.fields(parsed.info))
                self.assertEqual((parsed.data, rebuilt.data, built.data), (wire, wire, wire))
                self.assertEqual(len(messages), 3, messages)
                for message in messages:
                    self.assertRegex(message, PATTERN)

    def test_32_octets(self) -> None:
        for version in (DTLS10, DTLS12):
            with self.subTest(version=version.hex()), mimic('wireshark'):
                self.silent(hello(bytes(32), version=version))


class DPKTScapyTests(_Case):
    """Neither DPKT nor Scapy dissects DTLS, so each is as unset."""

    def test_as_unset(self) -> None:
        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                self.warns(hello(bytes(33)))
                self.silent(hello(bytes(255), version=DTLS12))


if __name__ == '__main__':
    unittest.main()
