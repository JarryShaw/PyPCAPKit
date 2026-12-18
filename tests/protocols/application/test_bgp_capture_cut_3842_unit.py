# -*- coding: utf-8 -*-
"""A BGP-4 message the capture cuts inside a frame reads short (#3842).

Inside a frame the frame's lengths say where a message ends, so a capture ending inside
one cuts it short rather than ending it: TCP hands ``BGPv4`` the octets captured and the
Length the IPv4 total length backs. ``BGPv4.read`` refused the cut as a message shorter
than its Length, so TCP kept the payload ``Raw``, where TLS and HTTP/2 read the same cut.
The octets past the header are kept as captured, zeros past the cut, unread by the Type,
and rebuild as captured. A cut in the header, a segment shorter than the Length, a
message the data ends inside on its own (#3835), and an OPEN holding a Version other
than 4 (#3234) are still refused.

Every octet string is built here.

"""
from __future__ import annotations

import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

MARKER = b'\xff' * 16


def msg(type_: int, body: bytes = b'') -> bytes:
    """A message of ``type_`` carrying ``body`` (RFC 4271 section 4.1)."""
    return MARKER + struct.pack('!HB', 19 + len(body), type_) + body


#: A message of each Type with octets past its header, none of which its parse warns
#: of: an OPEN from AS 65001 of a Hold Time of 180, an UPDATE withdrawing 10.0.0.0/8,
#: a Cease of Administrative Reset, and a ROUTE-REFRESH of IPv4 unicast (RFC 4271
#: sections 4.2, 4.3 and 4.5, RFC 4486 section 4, RFC 2918 section 3).
MESSAGES = {
    'OPEN': msg(1, bytes.fromhex('04' 'fde9' '00b4' '0a000001' '00')),
    'UPDATE': msg(2, bytes.fromhex('0002' '080a' '0000')),
    'NOTIFICATION': msg(3, bytes.fromhex('0604')),
    'ROUTE-REFRESH': msg(5, bytes.fromhex('0001' '00' '01')),
}


def open_(version: int) -> bytes:
    """``MESSAGES['OPEN']`` of ``version`` (RFC 4271 section 4.2)."""
    return MESSAGES['OPEN'][:19] + bytes((version,)) + MESSAGES['OPEN'][20:]


def datagram(app: bytes) -> bytes:
    """``app`` to TCP port 179, where BGP is bound, in an IPv4 datagram declaring all of it."""
    return wire.ipv4(wire.tcp(app, seq=1, ack=1, dport=179), proto=6)


def cuts() -> 'list[tuple[str, bytes, int]]':
    """Each message, and each count of the octets past its header a capture keeps."""
    return [(name, message, keep) for name, message in MESSAGES.items() for keep in range(len(message) - 19)]


class CaptureCutTests(unittest.TestCase):
    """A message cut at every octet past its header (#3842)."""

    def assert_cut(self, bgp: 'Any', message: bytes, keep: int) -> None:
        """``bgp`` holds the first ``keep`` octets past the header of ``message``, and rebuilds them."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        body = message[19:]
        self.assertIsInstance(bgp, BGPv4)
        self.assertEqual(bgp.data, message[:19 + keep])
        self.assertEqual(bgp.info.length, len(message))
        self.assertEqual(bgp.info.type, message[18])
        self.assertEqual(bgp.info['__short_read__'], ('message', keep))
        self.assertEqual(bgp.info.message, body[:keep] + bytes(len(body) - keep))
        self.assertIsInstance(bgp.payload, NoPayload)
        self.assertEqual(BGPv4.from_data(bgp.info).data, bgp.data)
        self.assertEqual(BGPv4.from_data(bgp.info.to_dict()).data, bgp.data)

    def test_cut_through_tcp_at_every_octet(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for name, message, keep in cuts():
            packet = datagram(message)
            raw = packet[:len(packet) - len(message) + 19 + keep]
            with self.subTest(message=name, keep=keep):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    ipv4 = IPv4(raw, len(raw))
                    self.assertEqual(str(ipv4.protochain), 'IPv4:TCP:BGP-4')
                    self.assert_cut(ipv4.payload.payload, message, keep)
                    self.assertEqual(IPv4.from_data(ipv4.info).data, raw)
                    self.assertEqual(IPv4.from_data(ipv4.info.to_dict()).data, raw)
                self.assertEqual([str(item.message) for item in caught], [])

    def test_cut_given_the_frames_length(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for name, message, keep in cuts():
            with self.subTest(message=name, keep=keep):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    self.assert_cut(BGPv4(message[:19 + keep], len(message)), message, keep)
                self.assertEqual([str(item.message) for item in caught], [])

    def test_cut_by_a_capture_record(self) -> None:
        """The issue's reproduction: a PCAP record whose captured length is below the original."""
        import pcapkit

        message = MESSAGES['UPDATE']
        frame = wire.ethernet(datagram(message), 0x0800)
        size = len(frame) - 3
        capture = (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
                   + struct.pack('<IIII', 1, 0, size, len(frame)) + frame[:size])
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extraction = pcapkit.extract(fin=io.BytesIO(capture))
        first = extraction.frame[0]  # type: Any
        self.assert_cut(first['TCP'].payload, message, len(message) - 19 - 3)

    def test_whole_message_is_the_control(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for name, message in MESSAGES.items():
            packet = datagram(message)
            for via, bgp in (('TCP', IPv4(packet, len(packet)).payload.payload), ('BGPv4', BGPv4(message))):
                with self.subTest(message=name, via=via):
                    self.assertIsInstance(bgp, BGPv4)
                    self.assertNotIn('__short_read__', bgp.info)
                    self.assertNotIsInstance(bgp.info.message, bytes)
                    self.assertEqual(BGPv4.from_data(bgp.info).data, message)


class StillRefusedTests(unittest.TestCase):
    """What leaves no message to read the cut by is refused, as before (#3835)."""

    def test_on_its_own(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for name, message, keep in cuts():
            with self.subTest(message=name, keep=keep):
                with self.assertRaisesRegex(ProtocolError, rf'^BGP-4: length {len(message)} past the '
                                                           rf'{19 + keep} octet\(s\) on the wire$'):
                    BGPv4(message[:19 + keep])

    def assert_raw(self, raw: bytes, error: str) -> None:
        """The TCP payload of ``raw`` is kept ``Raw``, with ``error``."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw

        ipv4 = IPv4(raw, len(raw))
        self.assertEqual(str(ipv4.protochain), 'IPv4:TCP:Raw')
        self.assertIsInstance(ipv4.payload.payload, Raw)
        self.assertEqual(str(ipv4.payload.payload.info.error), error)

    def test_a_cut_in_the_header(self) -> None:
        packet = datagram(MESSAGES['UPDATE'])
        head = len(packet) - len(MESSAGES['UPDATE'])
        for keep in range(1, 19):
            with self.subTest(keep=keep):
                self.assert_raw(packet[:head + keep], f'BGP-4: invalid format: {keep} octet(s) for the header')

    def test_a_segment_short_of_its_length(self) -> None:
        for name, message, keep in cuts():
            with self.subTest(message=name, keep=keep):
                self.assert_raw(datagram(message[:19 + keep]),
                                f'BGP-4: length {len(message)} past the {19 + keep} octet(s) on the wire')

    def test_an_open_of_another_version(self) -> None:
        """Cut or whole, once the capture holds its Version, under every value of ``PCAPKIT_MIMIC``;
        cut before it, the OPEN reads short (#3234)."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for version in (1, 2, 3, 5):
            message = open_(version)
            packet = datagram(message)
            for keep in range(len(message) - 18):
                raw = packet[:len(packet) - len(message) + 19 + keep]
                for value in (None, 'wireshark', 'dpkt', 'scapy'):
                    with self.subTest(version=version, keep=keep, mimic=value), mimic(value):
                        if not keep:
                            ipv4 = IPv4(raw, len(raw))
                            self.assertEqual((str(ipv4.protochain), ipv4.payload.payload.info['__short_read__']),
                                             ('IPv4:TCP:BGP-4', ('message', 0)))
                            continue
                        error = f'BGP-4: [Type 1] unsupported version: {version}'
                        # NOTE: Through TCP, the base gives an OPEN the member of its Version (#3749),
                        # whose reading of these BGP-4 fields may warn.
                        if version in (2, 3):
                            with warnings.catch_warnings():
                                warnings.simplefilter('ignore')
                                self.assertEqual(str(IPv4(raw, len(raw)).protochain), f'IPv4:TCP:BGP-{version}')
                        else:
                            self.assert_raw(raw, f'BGP: invalid version: {version}')
                        with self.assertRaises(ProtocolError) as caught:
                            BGPv4(message[:19 + keep], len(message))
                        self.assertEqual(str(caught.exception), error)


if __name__ == '__main__':
    unittest.main()
