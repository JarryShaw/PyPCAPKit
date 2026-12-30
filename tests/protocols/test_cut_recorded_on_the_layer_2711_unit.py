# -*- coding: utf-8 -*-
"""A layer whose octets the capture cut short records the cut, and rebuilds as cut.

GitHub issue #2711: inside a frame, a message whose captured octets fall short of the
length its context gives it reads ``TRUNCATED``, from the length an enclosing IP layer
declares or, where no layer declares one, from the frame's original length (#2653,
#2689). Nothing recorded the cut on the message's own header, though, so rebuilt on its
own from its data model the message verified the octets captured and read ``INVALID``
with a ``ChecksumWarning``. Ruled on the issue: the layer records the cut, so its parse
and its rebuild agree. ``Schema``'s own short read covers a payload the data ends
inside, and a layer running to the end of a frame the capture cut short records the cut
on the last of its fields holding octets.

Each frame below is cut at every octet inside its message and read from a PCAP
savefile: GRE behind IPv4 and behind a Linux cooked-capture header, ICMP and IGMPv2
behind an IPv4 Total Length of 0, IGMPv2 behind IPv4, and UDP behind IPv4 and IPv6. The
message must record the cut and read as its context reads it, and its rebuild from its
data model and its dict must give the octets captured, read the same, and report
nothing. Whole frames, a wrong checksum and a cut in the Ethernet padding past a
declared length are the controls.

The octets and captures are built here; this module is unit-tier and reads no capture file.

"""
from __future__ import annotations

import io
import struct
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported as _reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked parse -> rebuild round trips.
__tier__ = 'ALL'

#: ``LINKTYPE_ETHERNET`` and ``LINKTYPE_LINUX_SLL``.
ETHERNET, LINUX_SLL = 1, 113
#: An IPv4 header of its own 20 octets, protocol 253, as GRE's payload.
INNER = bytes.fromhex('450000141234000040fd7b83c0000201c6336401')


def message(head: bytes, rest: bytes) -> bytes:
    """``head``, then the checksum over the whole message, then ``rest``."""
    return head + wire.checksum(head + b'\x00\x00' + rest).to_bytes(2, 'big') + rest


def gre(payload: bytes) -> bytes:
    """A GRE message with C set, carrying IPv4 ``payload``, checksummed."""
    head = struct.pack('>HH', 0x8000, 0x0800)
    return head + struct.pack('>HH', wire.checksum(head + bytes(4) + payload), 0) + payload


def tso(packet: bytes) -> bytes:
    """IPv4 ``packet`` with its Total Length 0, as segmentation offload leaves it."""
    head = bytearray(packet[:20])
    head[2:4], head[10:12] = bytes(2), bytes(2)
    head[10:12] = wire.checksum(bytes(head)).to_bytes(2, 'big')
    return bytes(head) + packet[20:]


def sll(packet: bytes) -> bytes:
    """``packet`` behind a Linux cooked-capture header naming ``ARPHRD_IPGRE``."""
    return struct.pack('>HHH', 0, 778, 0) + bytes(8) + struct.pack('>H', 0x0800) + packet


def pcap(linktype: int, packet: bytes, original: int) -> bytes:
    """A PCAP savefile of one frame holding ``packet`` of ``original`` octets on the wire."""
    return (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, linktype)
            + struct.pack('<IIII', 1, 0, len(packet), original) + packet)


def udp(data: bytes, *, version: int) -> bytes:
    """A UDP datagram of ``data``, checksummed over the IPv4 or IPv6 pseudo-header."""
    src, dst, nxt = ((wire.IPV4_A, wire.IPV4_B, b'\x00\x11') if version == 4
                     else (wire.IPV6_A, wire.IPV6_B, b'\x00\x00\x00\x11'))
    head = struct.pack('>HHH', 40000, 9, 8 + len(data))
    length = (8 + len(data)).to_bytes(2 if version == 4 else 4, 'big')
    pseudo = src + dst + (nxt + length if version == 4 else length + nxt)
    value = wire.checksum(pseudo + head + bytes(2) + data) or 0xFFFF
    return head + value.to_bytes(2, 'big') + data


ICMP = message(b'\x08\x00', b'\x00\x01\x00\x01' + b'echo-data-octets')
IGMP = message(b'\x16\x00', bytes([239, 1, 2, 3]) + b'trailing')
#: An IGMPv3 report of one group record, of 239.1.2.3 and its one source 10.0.0.1.
IGMPV3 = message(b'\x22\x00', bytes.fromhex('00000001' '04000001') + bytes([239, 1, 2, 3, 10, 0, 0, 1]))
GRE = gre(INNER)
#: A SETTINGS frame of three settings, then a connection-level WINDOW_UPDATE: each a
#: frame whose 3-octet Length counts its payload alone (RFC 9113, section 4.1).
SETTINGS = bytes.fromhex('000012' '04' '00' '00000000' '000100001000' '000300000064' '000400010000')
WINDOW_UPDATE = bytes.fromhex('000004' '08' '00' '00000000' '0000ffff')

#: Each frame: its link type, its octets, the layer holding its message, and the
#: octets of its message a cut must leave for the message to be its own layer.
FRAMES = {
    'GRE behind IPv4': (ETHERNET, wire.ethernet(wire.ipv4(GRE, proto=47), 0x0800), 'GRE', 8),
    'GRE behind LINUX_SLL': (LINUX_SLL, sll(GRE), 'GRE', 8),
    'GRE behind a Total Length of 0': (ETHERNET, wire.ethernet(tso(wire.ipv4(GRE, proto=47)), 0x0800), 'GRE', 8),
    'ICMP behind a Total Length of 0': (ETHERNET, wire.ethernet(tso(wire.ipv4(ICMP, proto=1)), 0x0800), 'ICMP', 8),
    'IGMPv2 behind IPv4': (ETHERNET, wire.ethernet(wire.ipv4(IGMP, proto=2), 0x0800), 'IGMPv2', 8),
    'IGMPv2 behind a Total Length of 0': (ETHERNET, wire.ethernet(tso(wire.ipv4(IGMP, proto=2)), 0x0800),
                                          'IGMPv2', 8),
}

#: Each UDP frame: its octets, and the octets of the datagram past its header.
DATAGRAMS = {
    'UDP behind IPv4': (wire.ethernet(wire.ipv4(udp(b'udp-payload-octets', version=4)), 0x0800), 18),
    'UDP behind IPv6': (wire.ethernet(wire.ipv6(udp(b'udp-payload-octets', version=6), nxt=17), 0x86DD), 18),
}

#: Each SCTP packet, and the octets of its last chunk.
SCTP_PACKETS = {
    # a DATA chunk of three octets and its pad octet, the last chunk's 20 octets
    'DATA': (bytes.fromhex('13881389112233441eca615f0003001300000007000100020000000001020300'), 20),
    # an INIT with four parameters, a DATA chunk of five octets, then a HEARTBEAT of 12
    'INIT, DATA, HEARTBEAT': (bytes.fromhex(
        '1388138911223344f8c903be0100003caabbccdd00010000000a000a0000000100050008c00002'
        '01000c000600050000000b000e6c6f63616c686f737400000000090008000003e8000300150000'
        '0007000100020000000061626364650000000400000c0001000778797a00'), 12),
}


def checksums(messages: 'list[str]') -> 'list[str]':
    """The checksum warnings among ``messages``; the savefile's own end is reported too."""
    return [line for line in messages if 'checksum' in line]


def ipv6_trailer(count: int) -> 'list[str]':
    """What a parse of IPv6 reports of ``count`` octets past its Payload Length, if any (#4323)."""
    text = (f'IPv6: {count} octets past the Payload Length are kept as a trailer, '
            'though no specification places them there')
    return [f'logged: {text}', f'warned: {text}'] if count else []


class CutRecordedOnTheLayerTests(unittest.TestCase):
    """A message the capture cut short records it, and its rebuild reads as cut."""

    def setUp(self) -> None:
        import pcapkit
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        self.pcapkit = pcapkit
        self.Status = ChecksumStatus
        patch = mock.patch.object(config, 'CHECKSUM_VERIFY', True)
        patch.start()
        self.addCleanup(patch.stop)

    def extract(self, linktype: int, packet: bytes, original: int) -> 'tuple[Any, list[str]]':
        """The frame a savefile of ``packet`` holds, and what reading it reported."""
        with _reported() as messages:
            frame = self.pcapkit.extract(fin=io.BytesIO(pcap(linktype, packet, original))).frame[0]
        return frame, messages

    def assertRebuildsAsCut(self, layer: 'Any') -> 'None':  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and status, quietly."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path), _reported() as messages:
                rebuilt = type(layer).from_data(data)
            self.assertEqual((rebuilt.data, rebuilt.info.get('checksum_status'), messages),
                             (layer.data, layer.info.get('checksum_status'), []))

    def test_a_cut_message_records_it_and_rebuilds_as_cut(self) -> None:
        for label, (linktype, whole, name, header) in FRAMES.items():
            span = len(whole) - whole.index(GRE if name == 'GRE' else ICMP if name == 'ICMP' else IGMP)
            for cut in range(1, span - header + 1):
                with self.subTest(frame=label, cut=cut):
                    frame, _ = self.extract(linktype, whole[:len(whole) - cut], len(whole))
                    layer = frame[name]
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    self.assertIs(layer.info.checksum_status, self.Status.TRUNCATED)
                    self.assertRebuildsAsCut(layer)
                    if 'Total Length of 0' in label:
                        # The cut is in the payload the IPv4 layer runs to the frame's end
                        # with, not in its empty trailer.
                        self.assertEqual(frame['IPv4'].info.get('__short_read__'),
                                         ('payload', span - cut))

    def test_a_frame_rebuilt_whole_reads_a_cut_no_layer_bounds_as_cut(self) -> None:
        """Rebuilt whole from its link layer, a cut frame reads as its parse did (#4101).

        Behind a Total Length of 0 or a Linux cooked-capture header, only the frame's
        lengths told the message's parse of the cut. At every cut in the message, the
        rebuild from the data model and its dict gives the octets and the data model
        parsed, reads the message truncated, and reports nothing the parse did not. A
        message IPv4 bounds is the control.
        """
        messages = {'GRE': GRE, 'ICMP': ICMP, 'IGMPv2': IGMP}
        frames = {label: (linktype, whole, name, len(messages[name]), header)
                  for label, (linktype, whole, name, header) in FRAMES.items()}
        frames['IGMPv3 behind a Total Length of 0'] = (
            ETHERNET, wire.ethernet(tso(wire.ipv4(IGMPV3, proto=2)), 0x0800), 'IGMPv3', len(IGMPV3), 8)
        for label, (packet, _) in SCTP_PACKETS.items():
            frames[f'SCTP {label} behind a Total Length of 0'] = (
                ETHERNET, wire.ethernet(tso(wire.ipv4(packet, proto=132)), 0x0800), 'SCTP', len(packet), 12)
        for label, (linktype, whole, name, span, header) in frames.items():
            for cut in range(1, span + 1):
                frame, parsed = self.extract(linktype, whole[:len(whole) - cut], len(whole))
                link = frame.payload
                for path, data in (('model', link.info), ('dict', link.info.to_dict())):
                    with self.subTest(frame=label, cut=cut, path=path):
                        with _reported() as reported:
                            rebuilt = type(link).from_data(data)
                        if cut <= span - header:  # the message is its own layer
                            self.assertEqual((frame[name].info.checksum_status, rebuilt[name].info.checksum_status),
                                             (self.Status.TRUNCATED,) * 2)
                        self.assertEqual((rebuilt.data, [line for line in reported if line not in parsed]),
                                         (whole[:len(whole) - cut], []))
                        self.assertEqual(rebuilt.info, link.info)

    def test_a_cut_lands_on_the_class_parsed_alone(self) -> None:
        """A cut a rebuild replays is recorded on the class its info names alone (#4101).

        Another class parsed at that depth, as a next layer tried and given up is, is
        read as its octets are, not as cut.
        """
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.protocols import protocol as base
        from pcapkit.protocols.internet.icmpv4 import ICMPv4
        from pcapkit.protocols.link.gre import GRE as Protocol_GRE
        from pcapkit.utilities.contextvars import frame_depth

        for klass, record in ((ICMPv4, ('data', 3)), (Protocol_GRE, None)):
            with self.subTest(recorded=klass.__name__):
                depth, cuts = frame_depth.set(1), base._replayed_cuts.set({1: (klass, ('data', 3), None)})
                try:
                    layer = ICMPv4(ICMP)
                finally:
                    base._replayed_cuts.reset(cuts)
                    frame_depth.reset(depth)
                found = cut_at(layer.__header__)
                self.assertEqual(None if found is None else (found.field, found.count), record)

    def test_a_hand_written_info_maps_only_the_cuts_its_rebuild_takes(self) -> None:
        """A payload that is no mapping, or a cut that is no field and count, maps no cut to replay (#4101).

        So a hand-written info fails, or rebuilds, as it did before its cuts were replayed.
        """
        from pcapkit.protocols import protocol as base
        from pcapkit.protocols.internet.icmpv4 import ICMPv4
        from pcapkit.protocols.internet.ipv4 import IPv4

        def cuts(payload: 'Any') -> 'Any':
            data = {'__next_type__': IPv4, '__next_name__': 'ipv4', 'ipv4': {
                '__short_read__': ('payload', 4), '__next_type__': ICMPv4, '__next_name__': 'icmpv4', 'icmpv4': payload}}
            try:
                return base._payload_cuts(data)
            except (AttributeError, IndexError, TypeError) as error:
                return type(error).__name__

        outer = {1: (IPv4, ('payload', 4), None)}
        for payload in (b'junk', 7, None, *({'__short_read__': pair} for pair in (
                5, ('data',), ('data', 3, 4), ('data', 'x'), (1, 2), ['data', 3], 'ab'))):
            with self.subTest(payload=payload):
                self.assertEqual(cuts(payload), outer)
        self.assertEqual(cuts({'__short_read__': ('data', 3)}), {**outer, 2: (ICMPv4, ('data', 3), None)})
        # A width that is no count is replayed as none, so the payload records its own (#4146).
        for width in (True, 'x', None, -5, 20):
            with self.subTest(width=width):
                self.assertEqual(cuts({'__short_read__': ('data', 3), '__short_width__': width}),
                                 {**outer, 2: (ICMPv4, ('data', 3), width if width == 20 else None)})

    def test_a_frame_cut_records_the_octets_it_missed(self) -> None:
        """A layer running to the end of a cut frame records the octets the capture missed (#4101).

        Its dict carries them and its ``repr`` leaves them out. A layer declaring
        its length records none, nor does the payload it bounds, and the rebuild
        leaves no count behind it.
        """
        from pcapkit.utilities.contextvars import replayed_missing

        cases = (('ICMP behind a Total Length of 0', ('Ethernet', 'IPv4', 'ICMP'), ()),
                 ('IGMPv2 behind IPv4', ('Ethernet',), ('IPv4', 'IGMPv2')))
        for label, missed, none in cases:
            linktype, whole, _, _ = FRAMES[label]
            for cut in (1, 5):
                with self.subTest(frame=label, cut=cut):
                    frame, _ = self.extract(linktype, whole[:len(whole) - cut], len(whole))
                    self.assertEqual([frame[name].info.get('__short_missing__') for name in missed + none],
                                     [cut] * len(missed) + [None] * len(none))
                    link = frame.payload
                    self.assertEqual(link.info.to_dict()['__short_missing__'], cut)
                    self.assertNotIn('__short_missing__', repr(link.info))
                    self.assertEqual(type(link).from_data(link.info).info, link.info)
                    self.assertEqual(dict(replayed_missing.get()), {})

    def test_a_hand_written_info_maps_only_the_counts_its_rebuild_takes(self) -> None:
        """A count of missed octets that is no positive integer maps none to replay (#4101)."""
        from pcapkit.protocols import protocol as base
        from pcapkit.protocols.internet.icmpv4 import ICMPv4
        from pcapkit.protocols.internet.ipv4 import IPv4

        for count in (True, 0, -1, '3', 2.0, None):
            with self.subTest(count=count):
                data = {'__next_type__': IPv4, '__next_name__': 'ipv4',
                        'ipv4': {'__short_missing__': count, '__next_type__': ICMPv4, '__next_name__': 'icmpv4',
                                 'icmpv4': {}}}
                self.assertEqual(base._payload_missing(data), {})
        data = {'__short_missing__': 4, '__next_type__': IPv4, '__next_name__': 'ipv4', 'ipv4': {'__short_missing__': 4}}
        self.assertEqual(base._payload_missing(data), {0: 4, 1: 4, 2: 4})

    def test_a_layer_declaring_a_length_records_its_cut(self) -> None:
        for label, (whole, data) in DATAGRAMS.items():
            for cut in range(1, data + 1):
                with self.subTest(frame=label, cut=cut):
                    frame, _ = self.extract(ETHERNET, whole[:len(whole) - cut], len(whole))
                    layer = frame['UDP']
                    self.assertEqual(layer.info.get('__short_read__'), ('payload', data - cut))
                    self.assertEqual(type(layer).from_data(layer.info).data, layer.data)

    def test_a_whole_message_is_verified(self) -> None:
        for label, (linktype, whole, name, _) in FRAMES.items():
            with self.subTest(frame=label):
                frame, messages = self.extract(linktype, whole, len(whole))
                layer = frame[name]
                self.assertIsNone(layer.info.get('__short_read__'))
                self.assertEqual((layer.info.checksum_status, checksums(messages)), (self.Status.VALID, []))
                self.assertRebuildsAsCut(layer)

    def test_a_wrong_checksum_still_warns(self) -> None:
        bad = GRE[:4] + (int.from_bytes(GRE[4:6], 'big') ^ 0x0101).to_bytes(2, 'big') + GRE[6:]
        for label, linktype, whole in (('IPv4', ETHERNET, wire.ethernet(wire.ipv4(bad, proto=47), 0x0800)),
                                       ('LINUX_SLL', LINUX_SLL, sll(bad))):
            with self.subTest(frame=label):
                frame, messages = self.extract(linktype, whole, len(whole))
                self.assertIs(frame['GRE'].info.checksum_status, self.Status.INVALID)
                self.assertRegex(' '.join(messages), r'GRE: checksum 0x[0-9a-f]{4} is wrong;')

    def test_a_cut_past_a_declared_length_is_not_the_message(self) -> None:
        # The frame is padded past the datagram IPv4 declares, and cut in that padding only.
        whole = wire.ethernet(wire.ipv4(ICMP, proto=1), 0x0800) + bytes(8)
        frame, messages = self.extract(ETHERNET, whole[:-4], len(whole))
        layer = frame['ICMP']
        self.assertIsNone(layer.info.get('__short_read__'))
        self.assertEqual((layer.info.checksum_status, checksums(messages)), (self.Status.VALID, []))
        self.assertRebuildsAsCut(layer)

    def test_a_layer_declaring_its_length_records_no_frame_cut_past_it(self) -> None:
        # Behind an IPv4 Total Length of 0 the frame's cut reaches every layer, so
        # IPv4 and Ethernet, declaring no length, record it. UDP declares its Length
        # and an HTTP/2 frame its own, so a cut at or past those ends is none of theirs.
        datagram = wire.ethernet(tso(wire.ipv4(udp(b'hello', version=4))), 0x0800)
        whole = datagram + bytes(20)
        for where, keep in (('at its end', len(datagram)), ('3 into the padding', len(datagram) + 3),
                            ('19 into the padding', len(datagram) + 19), ('inside its data', len(datagram) - 2)):
            with self.subTest(layer='UDP', cut=where):
                frame, _ = self.extract(ETHERNET, whole[:keep], len(whole))
                record = ('payload', 3) if keep < len(datagram) else None
                self.assertEqual(frame['UDP'].info.get('__short_read__'), record)
                self.assertEqual(frame['IPv4'].info.get('__short_read__'), ('payload', keep - 34))
                self.assertEqual(frame['Ethernet'].info.get('__short_read__'), ('payload', keep - 14))
                self.assertEqual(type(frame['UDP']).from_data(frame['UDP'].info).data, frame['UDP'].data)

        segment = wire.ethernet(tso(wire.ipv4(wire.tcp(SETTINGS + WINDOW_UPDATE, seq=1, dport=80), proto=6)),
                                0x0800)
        for where, keep in (('at the first frame\'s end', len(segment) - len(WINDOW_UPDATE)),
                            ('inside the next frame', len(segment) - 1)):
            with self.subTest(layer='HTTP/2', cut=where):
                frame, _ = self.extract(ETHERNET, segment[:keep], len(segment))
                first = frame['TCP'].payload
                self.assertEqual((type(first).__name__, first.info.get('__short_read__')), ('HTTPv2', None))
                with _reported() as messages:
                    rebuilt = type(first).from_data(first.info)
                self.assertEqual((rebuilt.data, messages), (first.data, []))

    def test_a_layer_ending_in_a_list_records_the_cut_on_its_trailer(self) -> None:
        # SCTP behind an IPv4 Total Length of 0 ends in its chunk list, whose buffer holds
        # only the chunks it took, so a cut recorded there would drop the trailer a cut
        # chunk is kept in. The cut goes on the trailer, never the list: the packet reads
        # as cut and rebuilds as captured, quietly (#3949).
        for label, (packet, last) in SCTP_PACKETS.items():
            segment = wire.ethernet(tso(wire.ipv4(packet, proto=132)), 0x0800)
            whole = segment + bytes(20)
            # Each cut: where the frame ends against the packet's end, and the trailer's octets.
            cuts = {'at its end': (0, 0), '3 into the padding': (3, 3), '2 inside the last chunk': (-2, last - 2),
                    'at a chunk boundary': (-last, 0)}
            for where, (cut, kept) in cuts.items():
                keep = len(segment) + cut
                with self.subTest(packet=label, cut=where):
                    frame, messages = self.extract(ETHERNET, whole[:keep], len(whole))
                    sctp = frame['SCTP']
                    self.assertEqual(sctp.data, whole[34:keep])
                    self.assertEqual((sctp.info.get('__short_read__'), sctp.info.checksum_status, checksums(messages)),
                                     (('trailer', kept), self.Status.TRUNCATED, []))
                    self.assertRebuildsAsCut(sctp)
            # A frame captured whole records nothing; without padding it verifies.
            for where, data in (('whole', segment), ('whole and padded', whole)):
                with self.subTest(packet=label, cut=where):
                    frame, messages = self.extract(ETHERNET, data, len(data))
                    sctp = frame['SCTP']
                    self.assertIsNone(sctp.info.get('__short_read__'))
                    if data is segment:
                        self.assertEqual((sctp.info.checksum_status, checksums(messages)), (self.Status.VALID, []))
                        self.assertRebuildsAsCut(sctp)

    def test_a_layer_ending_in_a_list_records_a_cut_short_of_its_declared_length(self) -> None:
        # Behind an IPv4 Total Length the frame's lengths are cleared, and SCTP reads the cut
        # from the length IPv4 declares. A chunk the data ends inside is handed to the trailer,
        # which records the cut as declared; parsed on its own, as the capture's. Where the data
        # ends in the chunk list itself, in the last chunk's pad octet or at a chunk boundary,
        # the list's own record stands, as its buffer holds every octet read. Either way the
        # packet reads as cut and rebuilds as captured, quietly (#3949).
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        records = {
            'DATA': {'1 short': (-1, ('chunks', 19)), '2 inside the last chunk': (-2, ('trailer', 18)),
                     'at a chunk boundary': (-20, ('chunks', 0))},
            'INIT, DATA, HEARTBEAT': {'1 short': (-1, ('trailer', 11)),
                                      '2 inside the last chunk': (-2, ('trailer', 10)),
                                      'at a chunk boundary': (-12, ('chunks', 84))},
        }
        for label, (packet, _) in SCTP_PACKETS.items():
            whole = wire.ethernet(wire.ipv4(packet, proto=132), 0x0800)
            for where, (cut, record) in records[label].items():
                with self.subTest(packet=label, cut=where):
                    frame, messages = self.extract(ETHERNET, whole[:cut], len(whole))
                    sctp = frame['SCTP']
                    self.assertEqual(sctp.data, whole[34:cut])
                    self.assertEqual((sctp.info.get('__short_read__'), sctp.info.checksum_status, checksums(messages)),
                                     (record, self.Status.TRUNCATED, []))
                    if record[0] == 'trailer':
                        self.assertEqual(cut_at(sctp.__header__).cause, 'declared')
                    self.assertRebuildsAsCut(sctp)
            # On its own, short of the length it is given, the trailer's cut is the capture's.
            with self.subTest(packet=label, cut='2 inside the last chunk, on its own'):
                with _reported() as messages:
                    sctp = SCTP(packet[:-2], len(packet))
                self.assertEqual((sctp.info.get('__short_read__'), cut_at(sctp.__header__).cause,
                                  sctp.info.checksum_status, messages),
                                 (records[label]['2 inside the last chunk'][1], 'capture', self.Status.TRUNCATED, []))
                self.assertRebuildsAsCut(sctp)
            # A packet captured whole records nothing, and is verified: a wrong checksum warns.
            with self.subTest(packet=label, cut='whole'):
                frame, messages = self.extract(ETHERNET, whole, len(whole))
                sctp = frame['SCTP']
                self.assertIsNone(sctp.info.get('__short_read__'))
                self.assertEqual((sctp.info.checksum_status, checksums(messages)), (self.Status.VALID, []))
                self.assertRebuildsAsCut(sctp)
            wrong = bytes(octet ^ 0x5A for octet in packet[8:12])
            bad = wire.ethernet(wire.ipv4(packet[:8] + wrong + packet[12:], proto=132), 0x0800)
            with self.subTest(packet=label, cut='whole, its checksum wrong'):
                frame, messages = self.extract(ETHERNET, bad, len(bad))
                sctp = frame['SCTP']
                self.assertIsNone(sctp.info.get('__short_read__'))
                self.assertIs(sctp.info.checksum_status, self.Status.INVALID)
                self.assertRegex(' '.join(checksums(messages)),
                                 f'SCTP: checksum {wrong.hex()} is wrong; {packet[8:12].hex()} expected')

    def test_an_ipv6_header_past_its_payload_length_stays_raw_in_a_cut_frame(self) -> None:
        # With #2694's capture-cut test on each header IPv6 walks: a padded frame cut at
        # the IP end or in the padding records nothing on IPv6, whose Payload Length
        # its octets cover, and a 16-octet Hop-by-Hop header under a Payload Length of 8
        # runs past it, so it stays Raw whether or not the frame was cut. The packet passes
        # Ethernet's pad, so the octets past it warn as a trailer (#4323).
        hop = bytes([59, 1, 0, 1, 4, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 0])
        packet = wire.ethernet(b'\x60\x00\x00\x00\x00\x08\x00\x40' + wire.IPV6_A + wire.IPV6_B + hop[:8], 0x86DD)
        whole = packet + bytes(12)
        for where, keep in (('whole', len(whole)), ('at the packet end', len(packet)),
                            ('inside the padding', len(packet) + 4)):
            with self.subTest(cut=where):
                frame, messages = self.extract(ETHERNET, whole[:keep], len(whole))
                ipv6 = frame['IPv6']
                self.assertEqual(type(ipv6.payload).__name__, 'Raw')
                self.assertNotIn('hopopt', ipv6.info)
                self.assertIsNone(ipv6.info.get('__short_read__'))
                self.assertEqual([line for line in messages if 'EOF' not in line], ipv6_trailer(keep - len(packet)))
                with _reported() as rebuilt_messages:
                    rebuilt = type(ipv6).from_data(ipv6.info)
                self.assertEqual((rebuilt.data, rebuilt_messages), (ipv6.data, ipv6_trailer(keep - len(packet))))

    def test_an_ip_layer_covered_to_its_length_records_no_cut(self) -> None:
        # The frame is padded past the packet, and cut at the packet's end or inside
        # the padding: the IP layer, a Hop-by-Hop header it carries and its UDP
        # datagram are whole, while Ethernet, declaring no length, is cut with the frame.
        hop = bytes([17, 0, 1, 4, 0, 0, 0, 0])
        packets = {
            'IPv4': (wire.ethernet(wire.ipv4(udp(b'hello', version=4)), 0x0800), ()),
            'IPv6': (wire.ethernet(wire.ipv6(udp(b'hello', version=6), nxt=17), 0x86DD), ()),
            'IPv6 with HOPOPT': (wire.ethernet(wire.ipv6(hop + udp(b'hello', version=6), nxt=0), 0x86DD),
                                 ('HOPOPT',)),
        }
        for label, (packet, headers) in packets.items():
            whole = packet + bytes(max(60 - len(packet), 8))
            for where, keep in (('at the packet end', len(packet)), ('inside the padding', len(packet) + 2)):
                with self.subTest(packet=label, cut=where):
                    frame, _ = self.extract(ETHERNET, whole[:keep], len(whole))
                    names = ('IPv6' if 'IPv6' in label else 'IPv4', 'UDP')
                    self.assertEqual({name: frame[name].info.get('__short_read__') for name in names},
                                     dict.fromkeys(names))
                    # an IPv6 extension header is held in the IPv6 layer's info, not as a layer
                    self.assertEqual([frame['IPv6'].info[name.lower()].get('__short_read__') for name in headers],
                                     [None] * len(headers))
                    self.assertEqual(frame['Ethernet'].info.get('__short_read__'), ('payload', keep - 14))
                    for name in names:
                        # UDP rebuilt alone has no pseudo-header to verify against; the IPv4 packet
                        # ends inside Ethernet's pad, and no IPv6 packet does, so its trailer warns (#4323)
                        with self.subTest(layer=name), _reported() as messages:
                            rebuilt = type(frame[name]).from_data(frame[name].info)
                        self.assertEqual((rebuilt.data, messages),
                                         (frame[name].data, ipv6_trailer(keep - len(packet)) if name == 'IPv6' else []))


if __name__ == '__main__':
    unittest.main()
