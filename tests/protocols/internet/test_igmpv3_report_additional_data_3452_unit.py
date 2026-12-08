# -*- coding: utf-8 -*-
"""An IGMPv3 Report's Additional Data reads into its payload, with no phantom record (GitHub issue #3452).

RFC 3376 section 4.2.11 has a receiver ignore the octets past a Report's last Group Record,
so ``GroupRecordField`` ends the records at those Number of Group Records counts, and inside
a frame before one whose 8 octets ahead of its sources the message ends inside: no record
is read from either. Every value of ``PCAPKIT_MIMIC`` reads those octets silently into the
Report's payload, whatever their length, and rebuilds them byte-exactly, as
``dissect_igmp_v3_report`` (``epan/dissectors/packet-igmp.c``) reads the records counted
and leaves the rest undissected, which tshark 5.0.0 flags in none of these cases. Section
4.2.11 also has a sender include none, so a fresh construction with them is refused unset
and under ``dpkt``, as the owner ruled on #3453, and built under ``wireshark`` and
``scapy``, as ``TheInstalledScapyTests`` checks Scapy 2.8.0 does. A capture cut stays a
short read. Section 4.1.10 sets the same rules for the octets past a Query's sources, which
``dissect_igmp_v3_query`` leaves undissected too, so a fresh Query with them is refused alike
(#3452). Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

HAS_SCAPY = importlib.util.find_spec('scapy') is not None
HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: Every value of ``PCAPKIT_MIMIC``.
VALUES = (None, 'dpkt', 'wireshark', 'scapy')

#: The values a fresh construction with Additional Data is refused under.
REFUSED = (None, 'dpkt')


def record(record_type: int, group: int, sources: 'tuple[int, ...]' = (), aux: bytes = b'') -> bytes:
    """A Group Record of ``record_type`` for 239.0.0.``group``, its sources 10.0.0.``n`` each."""
    return (bytes([record_type, len(aux) // 4]) + len(sources).to_bytes(2, 'big') + bytes([239, 0, 0, group])
            + b''.join(bytes([10, 0, 0, source]) for source in sources) + aux)


def report(*records: bytes, count: 'Optional[int]' = None, tail: bytes = b'') -> bytes:
    """An IGMPv3 Report counting ``count`` records, the ``records`` by default, then ``tail``."""
    count = len(records) if count is None else count
    rest = b'\x00\x00' + count.to_bytes(2, 'big') + b''.join(records) + tail
    return b'\x22\x00' + wire.checksum(b'\x22\x00\x00\x00' + rest).to_bytes(2, 'big') + rest


#: The records ahead of it: none, one, and two, the first with a word of Auxiliary Data.
LEADING = record(4, 3, (2,), b'AUX!')
HEADS = ((), (record(1, 5, (1,)),), (LEADING, record(1, 5, (1,))))

#: :data:`LEADING` with no Auxiliary Data.
PLAIN = record(4, 3, (2,))

#: Additional Data: too few octets for a record, a record's 8 octets ahead of its sources,
#: whole records, and octets whose Number of Sources runs past them.
TAILS = (b'A', b'ABC', b'ABCD', b'ABCDEFG', bytes(8), bytes(12), bytes(range(0x41, 0x54)), bytes(20),
         record(1, 5, (1,)), record(2, 9) + b'AB', b'\xff' * 9)

#: Octets left past the records present, too few for the next one counted.
LEFT = (b'A', b'abc', bytes(7))

#: The sources of a Query: none, one, and two.
SOURCES = ((), (1,), (1, 2))


def query(*sources: int, tail: bytes = b'') -> bytes:
    """An IGMPv3 General Query, QRV 2 and QQIC 125, for the sources 10.0.0.``n``, then ``tail``."""
    rest = (bytes(4) + b'\x02\x7d' + len(sources).to_bytes(2, 'big')
            + b''.join(bytes([10, 0, 0, source]) for source in sources) + tail)
    return b'\x11\x64' + wire.checksum(b'\x11\x64\x00\x00' + rest).to_bytes(2, 'big') + rest


def refused(octets: int, past: str = 'the last group record', code: int = 34) -> str:
    """What a fresh construction with ``octets`` of Additional Data is refused with."""
    return f'IGMPv3: [TypeNo {code}] additional data: {octets} octet(s) past {past}'


def plain(heads: 'tuple[bytes, ...]', value: 'Optional[str]') -> 'tuple[bytes, ...]':
    """``heads``, with :data:`PLAIN` for :data:`LEADING` under ``scapy``, which reads Auxiliary Data as
    the next record (#3459)."""
    return tuple(PLAIN if value == 'scapy' and each == LEADING else each for each in heads)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


class AdditionalDataTests(unittest.TestCase):
    """Additional Data and a count past the records present, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, raw: bytes, *, framed: bool, captured: 'Optional[int]' = None) -> 'tuple[Any, Any, list[str]]':
        """``raw`` read as IGMP, on its own or behind IPv4, cut to ``captured`` octets, and its reports."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = None
        with reported() as messages:
            if framed:
                frame = wire.ipv4(raw, proto=2)[:None if captured is None else 20 + captured]
                packet = IPv4(io.BytesIO(frame), len(frame))
                layer = packet.payload
            else:
                layer = IGMP(io.BytesIO(raw), len(raw))
        self.assertIsInstance(layer, IGMPv3)
        return packet, layer, messages

    def rebuilds(self, packet: 'Any', layer: 'Any', raw: bytes) -> None:
        """``layer`` rebuilds as ``raw``, and ``packet`` as its frame, silently."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = IGMPv3.from_data(data)
            self.assertEqual(bytes(again).hex(), raw.hex())
            self.assertEqual(messages, [])
        with reported():
            self.assertEqual(IGMPv3.from_data(layer.info).info, layer.info)
        if packet is not None:
            with reported() as messages:
                again = IPv4.from_data(packet.info)
            self.assertEqual(bytes(again).hex(), bytes(packet).hex())
            self.assertEqual(messages, [])

    def test_it_reads_silently_into_the_payload(self) -> None:
        for value in VALUES:
            for heads in HEADS:
                for tail in TAILS:
                    raw = report(*plain(heads, value), tail=tail)
                    for framed in (True, False):
                        with self.subTest(mimic=value, records=len(heads), tail=tail.hex(), framed=framed), \
                                mimic(value):
                            packet, layer, messages = self.read(raw, framed=framed)
                            self.assertEqual(messages, [])
                            info = layer.info
                            # RFC 3376 section 4.2.11: the octets past the records counted, no record of them
                            self.assertEqual((info.num_group_records, len(info.records)), (len(heads), len(heads)))
                            self.assertEqual(layer.payload.data.hex(), tail.hex())
                            self.assertEqual(info.length, len(raw) - len(tail))
                            self.assertIsNone(info.get('__short_read__'))
                            self.rebuilds(packet, layer, raw)

    def test_a_construction_is_refused_unset_and_under_dpkt_alone(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            # a fresh construction is refused Auxiliary Data but under ``wireshark`` (#3487), and Scapy 2.8.0 reads
            # none (#3459)
            heads = HEADS[2] if value == 'wireshark' else (PLAIN, *HEADS[2][1:])
            aux = b'AUX!' if value == 'wireshark' else b''
            fields = [{'record_type': 4, 'multicast_address': '239.0.0.3', 'sources': ['10.0.0.2'], 'aux_data': aux},
                      {'record_type': 1, 'multicast_address': '239.0.0.5', 'sources': ['10.0.0.1']}]
            for tail in TAILS:
                raw = report(*heads, tail=tail)
                for cls, extra in ((IGMPv3, {}), (IGMP, {'version': 3})):
                    with self.subTest(mimic=value, tail=tail.hex(), via=cls.__name__), mimic(value):
                        if value in REFUSED:
                            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused(len(tail)))}$'):
                                cls.from_fields(type=0x22, records=fields, payload=tail, **extra)
                        else:
                            with reported() as messages:
                                made = cls.from_fields(type=0x22, records=fields, payload=tail, **extra)
                            self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
                # without them it builds, and a layer parsed inside a construction reads as a parse
                with self.subTest(mimic=value, tail=tail.hex(), via='IPv4'), mimic(value):
                    with reported() as messages:
                        alone = IGMPv3.from_fields(type=0x22, records=fields)
                        made = IPv4.from_fields(protocol=2, src='10.0.0.1', dst='224.0.0.22', payload=raw)
                    self.assertEqual(bytes(alone).hex(), report(*heads).hex())
                    self.assertEqual((made.payload.payload.data, messages), (tail, []))

    def test_a_query_reads_them_silently_and_a_construction_is_refused_unset_and_under_dpkt(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for sources in SOURCES:
                fields = {'type': 0x11, 'max_resp_code': 0x64, 'qrv': 2, 'qqic': 125,
                          'sources': [f'10.0.0.{source}' for source in sources]}
                for tail in TAILS:
                    raw = query(*sources, tail=tail)
                    for framed in (True, False):
                        with self.subTest(mimic=value, sources=len(sources), tail=tail.hex(), framed=framed), \
                                mimic(value):
                            packet, layer, messages = self.read(raw, framed=framed)
                            # RFC 3376 section 4.1.10: a receiver ignores them, so a parse and a rebuild keep them
                            self.assertEqual((messages, layer.payload.data.hex()), ([], tail.hex()))
                            self.assertEqual(layer.info.length, len(raw) - len(tail))
                            self.rebuilds(packet, layer, raw)
                    for cls, extra in ((IGMPv3, {}), (IGMP, {'version': 3})):
                        with self.subTest(mimic=value, sources=len(sources), tail=tail.hex(), via=cls.__name__), \
                                mimic(value):
                            if value in REFUSED:
                                message = refused(len(tail), 'the source list', 17)
                                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                                    cls.from_fields(payload=tail, **fields, **extra)
                            else:
                                with reported() as messages:
                                    made = cls.from_fields(payload=tail, **fields, **extra)
                                self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
                with self.subTest(mimic=value, sources=len(sources), tail=None), mimic(value):
                    self.assertEqual(bytes(IGMPv3.from_fields(**fields)).hex(), query(*sources).hex())

    def test_a_count_past_the_records_present_reads_no_phantom_record(self) -> None:
        # silently under ``scapy``, as the other values warn of it or refuse it (#3458)
        for heads in HEADS[1:]:
            for extra in (1, 2):
                for left in LEFT:
                    raw = report(*plain(heads, 'scapy'), count=len(heads) + extra, tail=left)
                    with self.subTest(records=len(heads), extra=extra, left=left.hex()), mimic('scapy'):
                        packet, layer, messages = self.read(raw, framed=True)
                        self.assertEqual(messages, [])
                        info = layer.info
                        self.assertEqual((info.num_group_records, len(info.records)),
                                         (len(heads) + extra, len(heads)))
                        self.assertEqual(layer.payload.data.hex(), left.hex())
                        self.assertIsNone(info.get('__short_read__'))
                        self.rebuilds(packet, layer, raw)
                    # on its own the end of the data is a cut, inside the record it ends (#2880), which
                    # ``wireshark``, whose data is the message, refuses (#3458)
                    for value in (None, 'dpkt', 'scapy'):
                        raw = report(*plain(heads, value), count=len(heads) + extra, tail=left)
                        with self.subTest(records=len(heads), extra=extra, left=left.hex(), mimic=value,
                                          framed=False), mimic(value):
                            _, layer, messages = self.read(raw, framed=False)
                            self.assertEqual(messages, [])
                            self.assertEqual(len(layer.info.records), len(heads) + 1)
                            self.assertIsNotNone(layer.info.get('__short_read__'))
                            self.rebuilds(None, layer, raw)
                # the control: a record counted whose 8 octets the message holds is read
                raw = report(*plain(heads, 'scapy'), count=len(heads) + extra, tail=record(2, 9))
                with self.subTest(records=len(heads), extra=extra, held=True), mimic('scapy'):
                    _, layer, _ = self.read(raw, framed=True)
                    self.assertEqual(len(layer.info.records), len(heads) + 1)
                    self.rebuilds(None, layer, raw)

    def test_a_capture_cut_inside_it_stays_a_short_read(self) -> None:
        for tail in TAILS:
            message = report(*HEADS[1], tail=tail)
            # the records end at octet 20, so the capture ends inside the payload
            for captured in range(21, len(message)):
                for value in VALUES:
                    with self.subTest(tail=tail.hex(), captured=captured, mimic=value), mimic(value):
                        packet, layer, messages = self.read(message, framed=True, captured=captured)
                        self.assertEqual(messages, [])
                        info = layer.info
                        self.assertEqual(len(info.records), 1)
                        self.assertEqual(layer.payload.data.hex(), tail[:captured - 20].hex())
                        self.assertIsNotNone(info.get('__short_read__'))
                        self.rebuilds(packet, layer, message[:captured])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads and builds the octets past the records and sources as the ``scapy`` rows have it."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes) -> 'tuple[list[Any], bytes]':
        """Scapy's records, and the octets it leaves as a ``Raw`` past them."""
        from scapy.layers.igmp import IGMPv3_MR
        from scapy.layers.inet import IP
        from scapy.packet import Raw

        message = IP(wire.ipv4(raw, proto=2)).payload
        assert isinstance(message, IGMPv3_MR)
        return list(message.records), message.payload.load if isinstance(message.payload, Raw) else b''

    def test_scapy_reads_and_builds_past_the_records_counted(self) -> None:
        from scapy.layers.igmp import IGMPv3_MQ, IGMPv3_MR, IGMPv3_MR_Group
        from scapy.layers.inet import IP
        from scapy.packet import Raw

        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        # records free of Auxiliary Data, of which Scapy 2.8.0 reads none
        heads = ((), (record(1, 5, (1,)),), (record(1, 3, (2,)), record(1, 5, (1,))))
        for each in heads:
            for tail in TAILS:
                raw = report(*each, tail=tail)
                with self.subTest(records=len(each), tail=tail.hex()):
                    records, data = self.theirs(raw)
                    self.assertEqual([bytes(item) for item in records], list(each))
                    self.assertEqual(data.hex(), tail.hex())
                    groups = [IGMPv3_MR_Group(item) for item in each]
                    built = bytes(IGMPv3_MR(records=groups) / Raw(tail)) if tail else bytes(IGMPv3_MR(records=groups))
                    fields = [{'record_type': group.rtype, 'multicast_address': group.maddr,
                               'sources': list(group.srcaddrs)} for group in groups]
                    with mimic('scapy'), reported() as messages:
                        ours = IGMPv3.from_fields(type=0x22, records=fields, payload=tail)
                    self.assertEqual((bytes(ours).hex(), messages), (built.hex(), []))
        # a Query's sources, and the octets past them as a Raw, which it builds
        for sources in SOURCES:
            for tail in TAILS:
                raw = query(*sources, tail=tail)
                with self.subTest(sources=len(sources), tail=tail.hex()):
                    message = IP(wire.ipv4(raw, proto=2)).payload
                    self.assertIsInstance(message, IGMPv3_MQ)
                    self.assertEqual(message.numsrc, len(sources))
                    self.assertEqual(message.payload.load, tail)
                    del message.payload
                    message.chksum = None
                    self.assertEqual(bytes(message / Raw(tail)).hex(), raw.hex())
        # too few octets for a record counted it keeps as a Raw among them, which pcapkit keeps as payload
        for each in heads[1:]:
            for left in LEFT:
                with self.subTest(records=len(each), left=left.hex()):
                    records, data = self.theirs(report(*each, count=len(each) + 1, tail=left))
                    self.assertEqual((len(records), data), (len(each) + 1, b''))
                    self.assertIsInstance(records[-1], Raw)
                    self.assertEqual(records[-1].load, left)


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDpktTests(unittest.TestCase):
    """dpkt reads no group record or source-list extension, as the ``dpkt`` rows have it."""

    def test_dpkt_reads_the_first_8_octets_alone(self) -> None:
        import dpkt

        messages = [report(*heads, tail=tail) for heads in HEADS for tail in TAILS]
        messages += [query(*sources, tail=tail) for sources in SOURCES for tail in TAILS]
        for raw in messages:
            with self.subTest(raw=raw.hex()):
                igmp = dpkt.ip.IP(wire.ipv4(raw, proto=2)).data
                self.assertIsInstance(igmp, dpkt.igmp.IGMP)
                self.assertEqual(igmp.data, raw[8:])


if __name__ == '__main__':
    unittest.main()
