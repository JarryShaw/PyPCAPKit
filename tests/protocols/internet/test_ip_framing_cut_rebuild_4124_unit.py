# -*- coding: utf-8 -*-
"""A cut IPv4 or IPv6 frame rebuilt counts the octets the capture cut off, as its parse did.

GitHub issue #4124: under ``PCAPKIT_MIMIC=wireshark`` an IP layer flags a length past
the octets on the wire, which count those the capture cut off the frame, as the frame's
lengths give them. A rebuild has no frame's lengths, so inside Ethernet it counted only
the octets it held, and flagged a Total Length or Payload Length its parse read within
the wire. The rebuild counts the octets its parse recorded as cut off (#4123) instead,
which a VLAN tag between, whose payload ran to the frame's end unsized, recorded none of.

GitHub issue #4133: an IP layer first in its frame, under link type 228 or 229, is
rebuilt on its own, which was not checked, so it lost the warning its parse gave inside
the frame. Its parse records the octets on the wire past its data as ``__framing__``,
and its rebuild checks its lengths against them. A packet parsed on its own, outside any
frame, records none, and neither it nor its rebuild is checked.

IPv4, IPv6 and IPv6 behind a Hop-by-Hop Options header are each cut at every octet inside
the IP layer, first in its frame, inside Ethernet and behind 802.1Q and 802.1ad tags,
under every mimic. The frame's parse warns as the specification has it, and its rebuild
from its data model and its dict warns the same, keeps the short read its parse recorded
and gives the octets captured. A length past the frame pins the count, which a frame cut
nowhere warns of as before.

The octets and captures are built here; this module is unit-tier and reads no capture file.

"""
from __future__ import annotations

import io
import itertools
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import VALUES, mimic
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of the IP layers, cut by cut.
__tier__ = 'LATEST'

#: ``LINKTYPE_ETHERNET``, ``LINKTYPE_IPV4`` and ``LINKTYPE_IPV6``.
ETHERNET, RAW_IPV4, RAW_IPV6 = 1, 228, 229
#: What the extraction reports of the savefile's own end, which no layer reports.
SAVEFILE_END = ('logged: EOF reached', 'warned: EOF reached')

UDP = wire.udp(b'payload!')
#: A Hop-by-Hop Options header of one PadN option, then UDP (RFC 8200, section 4.3).
HOPOPT = bytes((17, 0, 1, 4, 0, 0, 0, 0))


def total_length(packet: bytes, value: int) -> bytes:
    """IPv4 ``packet`` with its Total Length ``value``, checksummed."""
    head = bytearray(packet[:20])
    head[2:4], head[10:12] = value.to_bytes(2, 'big'), bytes(2)
    head[10:12] = wire.checksum(bytes(head)).to_bytes(2, 'big')
    return bytes(head) + packet[20:]


def payload_length(packet: bytes, value: int) -> bytes:
    """IPv6 ``packet`` with its Payload Length ``value``."""
    return packet[:4] + value.to_bytes(2, 'big') + packet[6:]


def tag(payload: bytes, ethertype: int) -> bytes:
    """An 802.1Q tag of VLAN 1 before ``payload`` of ``ethertype``."""
    return struct.pack('>HH', 1, ethertype) + payload


#: Where each IP layer is cut: how its frame is built from its octets and EtherType,
#: :data:`None` first in its frame, and how many layers before it record the octets cut off.
CARRIERS = {
    'first in its frame': (None, 0),
    'inside Ethernet': (wire.ethernet, 1),
    'behind a C-Tag': (lambda packet, ethertype: wire.ethernet(tag(packet, ethertype), 0x8100), 2),
    'behind an S-Tag': (lambda packet, ethertype: wire.ethernet(tag(packet, ethertype), 0x88A8), 2),
    'behind an S-Tag and a C-Tag': (
        lambda packet, ethertype: wire.ethernet(tag(tag(packet, ethertype), 0x8100), 0x88A8), 3),
}


def pcap(linktype: int, packet: bytes, original: int) -> bytes:
    """A PCAP savefile of one frame holding ``packet`` of ``original`` octets on the wire."""
    return (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, linktype)
            + struct.pack('<IIII', 1, 0, len(packet), original) + packet)


#: Each IP layer: its octets, its link type alone, its EtherType, its fixed header's
#: octets, and what its parse warns under ``wireshark`` once that header is whole.
PACKETS = {
    'IPv4': (wire.ipv4(UDP), RAW_IPV4, 0x0800, 20, None),
    'IPv6': (wire.ipv6(UDP, nxt=17), RAW_IPV6, 0x86DD, 40, None),
    'IPv6 behind a Hop-by-Hop Options header': (wire.ipv6(HOPOPT + UDP, nxt=0), RAW_IPV6, 0x86DD, 40, None),
    'IPv4 whose Total Length runs past the frame': (
        total_length(wire.ipv4(UDP), 40), RAW_IPV4, 0x0800, 20,
        'IPv4: Total Length 40 exceeds the framing length of 36 octets'),
    'IPv6 whose Payload Length runs past the frame': (
        payload_length(wire.ipv6(UDP, nxt=17), 20), RAW_IPV6, 0x86DD, 40,
        'IPv6: Payload Length 20 exceeds the framing length of 16 octets'),
}


def report(message: 'Optional[str]') -> 'list[str]':
    """What :func:`reported` collects of a :exc:`ProtocolWarning` of ``message``, logged and warned."""
    return [] if message is None else [f'logged: {message}', f'warned: {message}']


def records(layer: 'Any') -> 'list[tuple[str, Optional[tuple[str, int]], Optional[int], bool]]':
    """Each layer from ``layer`` on: its class, its short read, the octets it records as cut off,
    and whether it records those its framing check counted."""
    found = []
    while type(layer).__name__ != 'NoPayload':
        found.append((type(layer).__name__, layer.info.get('__short_read__'), layer.info.get('__short_missing__'),
                      '__framing__' in layer.info))
        layer = layer.payload
    return found


class IPFramingCutRebuildTests(unittest.TestCase):
    """A cut frame's IP layer rebuilt counts the octets cut off as its parse did."""

    def setUp(self) -> None:
        import pcapkit
        from pcapkit.utilities import config

        self.pcapkit = pcapkit
        # NOTE: The framing check is the only rule these frames meet.
        patch = mock.patch.object(config, 'CHECKSUM_VERIFY', False)
        patch.start()
        self.addCleanup(patch.stop)

    def extract(self, linktype: int, whole: bytes, kept: int) -> 'tuple[Any, list[str]]':
        """The link layer of a savefile holding ``kept`` octets of ``whole``, and what its parse reported."""
        with reported() as messages:
            frame = self.pcapkit.extract(fin=io.BytesIO(pcap(linktype, whole[:kept], len(whole)))).frame[0]
        return frame.payload, [line for line in messages if line not in SAVEFILE_END]

    def assertRebuildsAsParsed(self, link: 'Any', parsed: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``link`` rebuilt from its data model and its dict: its report, octets, dict and short reads."""
        for path, data in (('model', link.info), ('dict', link.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(link).from_data(data)
                self.assertEqual((messages, rebuilt.data, rebuilt.info.to_dict(), records(rebuilt)),
                                 (parsed, link.data, link.info.to_dict(), records(link)))

    def test_the_issue_reproduction_rebuilds_without_a_framing_warning(self) -> None:
        """The frames of #4124, cut by one octet inside Ethernet, rebuild as quietly as they parse."""
        frames = {
            'IPv4': bytes.fromhex('000000000000' '020000000001' '0800' '4500001c00000000401166cf0a0000010a000002'
                                  '04d2162e00080000'),
            'IPv6': wire.ethernet(wire.ipv6(wire.udp(b''), nxt=17), 0x86DD),
        }
        for label, whole in frames.items():
            with self.subTest(packet=label), mimic('wireshark'):
                link, parsed = self.extract(ETHERNET, whole, len(whole) - 1)
                self.assertEqual((parsed, link.info.get('__short_missing__')), ([], 1))
                with reported() as messages:
                    rebuilt = type(link).from_data(link.info.to_dict())
                self.assertEqual((messages, rebuilt.data), ([], whole[:-1]))

    def test_the_4133_reproduction_rebuilds_with_the_framing_warning(self) -> None:
        """The frames of #4133, first in their frames, rebuild warning as their parse did."""
        for label in ('IPv4 whose Total Length runs past the frame', 'IPv6 whose Payload Length runs past the frame'):
            packet, raw, _, _, warned = PACKETS[label]
            with self.subTest(packet=label), mimic('wireshark'):
                link, parsed = self.extract(raw, packet, len(packet))
                self.assertEqual((parsed, link.info.get('__framing__')), (report(warned), 0))
                self.assertRebuildsAsParsed(link, parsed)

    def test_a_packet_on_its_own_is_checked_by_neither_parse_nor_rebuild(self) -> None:
        """Outside any frame, the parse records no framing count, and its rebuild is not checked.

        A construction on its own records none either, while the IP layer an Ethernet
        construction parses as its payload records one, as a parse inside a frame.
        """
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.internet.ipv6 import IPv6
        from pcapkit.protocols.link.ethernet import Ethernet

        for label in ('IPv4 whose Total Length runs past the frame', 'IPv6 whose Payload Length runs past the frame'):
            packet, raw, ethertype, *_ = PACKETS[label]
            klass = IPv4 if raw == RAW_IPV4 else IPv6
            with self.subTest(packet=label), mimic('wireshark'):
                with reported() as messages:
                    layer = klass(packet)
                self.assertEqual((messages, '__framing__' in layer.info), ([], False))
                for data in (layer.info, layer.info.to_dict()):
                    with reported() as messages:
                        rebuilt = klass.from_data(data)
                    self.assertEqual((messages, rebuilt.data, rebuilt.info.to_dict()),
                                     ([], layer.data, layer.info.to_dict()))
                # NOTE: A record that is no count of octets is read as none.
                for framing in (True, -1, '0'):
                    with reported() as messages:
                        rebuilt = klass.from_data({**layer.info.to_dict(), '__framing__': framing})
                    self.assertEqual((messages, '__framing__' in rebuilt.info), ([], False))
                # NOTE: Nor does a construction on its own record one, but its payload is parsed, and does.
                made = klass.from_fields(payload=b'payload!')
                self.assertNotIn('__framing__', made.info)
                framed = Ethernet.from_fields(payload=made, type=ethertype).payload
                self.assertEqual((type(framed), framed.info.get('__framing__')), (klass, 0))

    def test_a_cut_at_every_octet_rebuilds_as_parsed(self) -> None:
        """Wherever it is framed, each cut inside the IP layer rebuilds warning as its parse did.

        The parse warns of a length past the wire, under ``wireshark``, once the fixed
        header is whole, and the IP layer then records the octets its check counted past
        its data. Each layer before the IP layer records the octets cut off, and the IP
        layer, whose own length bounds it, none, nor any after it.
        """
        for (label, (packet, raw, ethertype, header, warned)), (where, (frame, before)), value in itertools.product(
                PACKETS.items(), CARRIERS.items(), VALUES):
            whole = packet if frame is None else frame(packet, ethertype)
            start = len(whole) - len(packet)
            for kept in range(len(packet)):
                with self.subTest(packet=label, where=where, mimic=value, kept=kept), mimic(value):
                    link, parsed = self.extract(raw if frame is None else ETHERNET, whole, start + kept)
                    self.assertEqual(parsed, report(warned if value == 'wireshark' and kept >= header else None))
                    missing = [entry[2] for entry in records(link)]
                    self.assertEqual(missing, [len(packet) - kept] * before + [None] * (len(missing) - before))
                    framed = [entry[0] for entry in records(link) if entry[3]]
                    checked = value == 'wireshark' and kept >= header
                    self.assertEqual(framed, ['IPv4' if raw == RAW_IPV4 else 'IPv6'] * checked)
                    self.assertRebuildsAsParsed(link, parsed)

    def test_a_frame_cut_nowhere_warns_as_before(self) -> None:
        """A whole frame records nothing cut off, and its rebuild warns as its parse does."""
        for (label, (packet, raw, ethertype, _, warned)), (where, (frame, _)), value in itertools.product(
                PACKETS.items(), CARRIERS.items(), VALUES):
            whole = packet if frame is None else frame(packet, ethertype)
            with self.subTest(packet=label, where=where, mimic=value), mimic(value):
                link, parsed = self.extract(raw if frame is None else ETHERNET, whole, len(whole))
                self.assertEqual(parsed, report(warned if value == 'wireshark' else None))
                self.assertEqual([entry[2] for entry in records(link)], [None] * len(records(link)))
                self.assertRebuildsAsParsed(link, parsed)


if __name__ == '__main__':
    unittest.main()
