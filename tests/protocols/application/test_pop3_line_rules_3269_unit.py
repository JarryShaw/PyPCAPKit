# -*- coding: utf-8 -*-
"""POP3 lines breaking a format or value rule warn on a parse and are refused on a construction (#3269).

As ruled on #3234, POP3 reads each of these through ``pcapkit.utilities.conformance``:

* a status line over 512 octets, or a command line over 255, CRLF included (RFC 2449,
  section 4);
* status text that is not UTF-8 (RFC 1939, section 3; RFC 6856, section 2), and a parameter
  that is not ASCII, or not UTF-8 for ``USER``, ``PASS`` and ``APOP`` (RFC 6856,
  section 2.2), each kept as bytes;
* a challenge that is not Base64 (RFC 5034, section 4).

Unset, and under ``dpkt`` and ``scapy``, which dissect no POP3, a parse warns once per rule
and reads on, a rebuild gives the octets back and reports what the parse did, and a
construction is refused. Under ``wireshark``, whose ``dissect_pop`` checks none of them,
each reads and builds silently. Octets that are no whole response, challenge, command or
end of one still refuse, quietly (#2588). The segments travel in one TCP stream on port
110, which ``pcapkit.extract`` reads from a PCAP file written here.

"""
from __future__ import annotations

import contextlib
import os
import re
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')
#: The values whose engine dissects no POP3, so each site follows its RFC.
STRICT = (None, 'dpkt', 'scapy')


class Site(NamedTuple):
    """A line breaking a rule, as one segment of the stream."""

    #: Whether the client sends it, to port 110.
    client: bool
    #: Its octets.
    octets: bytes
    #: Data model fields its parse reads, by name.
    read: 'dict[str, Any]'
    #: The ``make()`` keywords that build it.
    fields: 'dict[str, Any]'
    #: What its parse reports, once per rule broken.
    messages: 'tuple[str, ...]'


SITES = (
    Site(False, b'+OK ' + b'x' * 507 + b'\r\n', {'status': '+OK', 'text': 'x' * 507},
         {'status': '+OK', 'text': 'x' * 507}, ('POP3: invalid status line length: 513',)),
    Site(True, b'USER ' + b'x' * 249 + b'\r\n', {'cmmd': 'USER', 'args': ('x' * 249,)},
         {'cmmd': 'USER', 'args': 'x' * 249}, ('POP3: invalid command line length: 256',)),
    Site(False, b'-ERR [IN-USE] \xff\xfe\r\n', {'status': '-ERR', 'text': b'[IN-USE] \xff\xfe', 'code': 'IN-USE'},
         {'status': '-ERR', 'text': b'[IN-USE] \xff\xfe'}, ('POP3: invalid status text: not UTF-8',)),
    Site(False, b'+OK ' + b'\xe9' * 507 + b'\r\n', {'status': '+OK', 'text': b'\xe9' * 507},
         {'status': '+OK', 'text': b'\xe9' * 507},
         ('POP3: invalid status line length: 513', 'POP3: invalid status text: not UTF-8')),
    Site(True, b'LIST \xe9\r\n', {'cmmd': 'LIST', 'args': (b'\xe9',)},
         {'cmmd': 'LIST', 'args': b'\xe9'}, ('POP3: invalid parameter: not ASCII',)),
    Site(True, b'APOP mrose \xe9\r\n', {'cmmd': 'APOP', 'args': ('mrose', b'\xe9')},
         {'cmmd': 'APOP', 'args': ['mrose', b'\xe9']}, ('POP3: invalid parameter: not UTF-8',)),
    Site(False, b'+ ab!d\r\n', {'challenge': 'ab!d'},
         {'challenge': 'ab!d'}, ('POP3: invalid challenge: not Base64',)),
    Site(False, b'+ YQ\xff=\r\n', {'challenge': b'YQ\xff='},
         {'challenge': b'YQ\xff='}, ('POP3: invalid challenge: not Base64',)),
)

#: Octets breaking POP3's structure, which each segment still keeps as ``Raw``: a status
#: line and more lines without their end, a challenge without its SP, a keyword outside
#: the grammar, and a line without its CRLF.
STRUCTURAL = (
    (False, b'+OK\r\na\r\n'),
    (False, b'+\r\n'),
    (True, b'USER\tmrose\r\n'),
    (False, b'+OK ' + b'x' * 600),
)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set ``pcapkit.utilities.config.MIMIC`` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the ``ProtocolWarning`` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


def checksum(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def write_stream(path: str, segments: 'tuple[tuple[bool, bytes], ...]') -> None:
    """Write ``segments`` as one Ethernet/IPv4/TCP stream between a client and port 110."""
    client, server = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 1])
    seq = {True: 1000, False: 5000}
    with open(path, 'wb') as file:
        file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for index, (from_client, payload) in enumerate(segments):
            src, dst = (client, server) if from_client else (server, client)
            ports = (40000, 110) if from_client else (110, 40000)
            tcp = struct.pack('!HHIIBBHHH', *ports, seq[from_client], seq[not from_client],
                              5 << 4, 0x18, 65535, 0, 0) + payload
            pseudo = src + dst + struct.pack('!BBH', 0, 6, len(tcp))
            tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
            seq[from_client] += len(payload)
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), index, 0x4000, 64, 6, 0, src, dst)
            ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
            frame = bytes.fromhex('020000000002' '020000000001' '0800') + ip + tcp
            file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)


class POP3LineRulesTests(unittest.TestCase):
    """Each site, read from a TCP stream, rebuilt and built, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-pop3-')
        self.addCleanup(tmpdir.cleanup)
        self.path = os.path.join(tmpdir.name, 'pop3.pcap')
        write_stream(self.path, (*((site.client, site.octets) for site in SITES), *STRUCTURAL))

    def extract(self, value: 'Optional[str]') -> 'tuple[list[Any], list[str]]':
        """The stream's frames, extracted under ``value``, and what the extraction reports."""
        import pcapkit

        with mimic(value), reported() as messages:
            extraction = pcapkit.extract(fin=self.path)
        self.addCleanup(close_extractor, extraction)
        return list(extraction.frame), messages

    def assertReads(self, frames: 'list[Any]') -> None:  # pylint: disable=invalid-name
        """Each site's segment reads as POP3, as its ``read`` says, and the rest as ``Raw``."""
        self.assertEqual([str(frame.protochain) for frame in frames],
                         ['Ethernet:IPv4:TCP:POP3'] * len(SITES) + ['Ethernet:IPv4:TCP:Raw'] * len(STRUCTURAL))
        for frame, site in zip(frames, SITES):
            layer = frame['POP3']
            with self.subTest(octets=site.octets[:16]):
                self.assertEqual(layer.data, site.octets)
                self.assertEqual({name: layer.info[name] for name in site.read}, site.read)
        for frame, (_, octets) in zip(frames[len(SITES):], STRUCTURAL):
            with self.subTest(octets=octets[:16]):
                self.assertEqual(frame['Raw'].data, octets)
                self.assertRegex(str(frame['Raw'].info.error), r'^POP3: invalid ')

    def test_a_parse_warns_once_per_rule_and_reads_on(self) -> None:
        for value in STRICT:
            with self.subTest(mimic=value):
                frames, messages = self.extract(value)
                self.assertReads(frames)
                self.assertEqual(messages, [message for site in SITES for message in site.messages])

    def test_wireshark_reads_them_silently(self) -> None:
        frames, messages = self.extract('wireshark')
        self.assertReads(frames)
        self.assertEqual(messages, [])

    def test_a_rebuild_is_byte_exact_and_reports_what_the_parse_did(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for value in VALUES:
            frames, _ = self.extract(value)
            for frame, site in zip(frames, SITES):
                expected = [] if value == 'wireshark' else list(site.messages)
                layer, tcp = frame['POP3'], frame['TCP']
                with self.subTest(mimic=value, octets=site.octets[:16]), mimic(value):
                    for data in (layer.info, layer.info.to_dict()):
                        with reported() as messages:
                            rebuilt = POP3.from_data(data)
                        self.assertEqual((rebuilt.data, rebuilt.info, messages), (site.octets, layer.info, expected))
                    with reported() as messages:
                        rebuilt = TCP.from_data(tcp.info)
                    self.assertEqual((rebuilt.data, messages), (tcp.data, expected))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        for value in STRICT:
            for site in SITES:
                for label, build in (('from_fields', POP3.from_fields), ('class', POP3)):
                    with self.subTest(mimic=value, octets=site.octets[:16], call=label), mimic(value), \
                            self.assertRaisesRegex(ProtocolError, rf'^{re.escape(site.messages[0])}$'):
                        build(**site.fields)

    def test_wireshark_builds_them_silently(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3

        frames, _ = self.extract('wireshark')
        for frame, site in zip(frames, SITES):
            for label, build in (('from_fields', POP3.from_fields), ('class', POP3)):
                with self.subTest(octets=site.octets[:16], call=label), mimic('wireshark'):
                    with reported() as messages:
                        made = build(**site.fields)
                    self.assertEqual((made.data, made.info, messages), (site.octets, frame['POP3'].info, []))

    def test_the_layer_is_read_as_it_was_built(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.contextvars import constructing

        site = SITES[-2]
        segment = struct.pack('!HHIIBBHHH', 110, 40000, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + site.octets
        with reported():
            pop3, tcp = POP3(site.octets), TCP(segment)
        cases = (
            ('parse', lambda: POP3(site.octets), [None]),
            ('from_data', lambda: POP3.from_data(pop3.info), ['data']),
            ('from_fields', lambda: POP3.from_fields(**site.fields), ['fields']),
            ('class', lambda: POP3(**site.fields), ['fields']),
            ('payload of a construction', lambda: TCP.from_fields(srcport=110, dstport=40000, payload=site.octets),
             [None]),
            # The payload is rebuilt first, then parsed again by the layer carrying it.
            ('payload of a rebuild', lambda: TCP.from_data(tcp.info), ['data', None]),
        )  # type: tuple[tuple[str, Callable[[], object], list[Optional[str]]], ...]
        seen = []  # type: list[Optional[str]]
        # make() checks what it wrote without reporting, so each path reaches the site once.
        with mock.patch('pcapkit.protocols.application.pop3.protocol.nonconforming',
                        lambda message, **_: seen.append(constructing.get())):
            for label, call, expected in cases:
                with self.subTest(call=label):
                    seen.clear()
                    call()
                    self.assertEqual(seen, expected)
        self.assertIsNone(constructing.get())


if __name__ == '__main__':
    unittest.main()
