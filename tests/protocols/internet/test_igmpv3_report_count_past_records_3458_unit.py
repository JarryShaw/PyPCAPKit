# -*- coding: utf-8 -*-
"""An IGMPv3 Report whose group records run past the message is no cut (GitHub issue #3458).

RFC 3376 section 4.2.3 has a Report's Number of Group Records count the Group Records it
holds, and section 4.2.4 each record's Number of Sources and Aux Data Len what follows it,
so a count past a message that ends there breaks the layout rather than marking a capture
cut. Unset, such a Report behind IPv4 reads, as #3433 has an MLDv2 record, the records the
message holds and the record it ends inside with the whole sources and the Auxiliary Data
it holds, the octets of a source it ends inside and too few for a record's 8 octets ahead
of its sources being the Report's payload (#3452); it warns once through ``nonconforming``,
naming the count of the field the message ends inside, rebuilds byte-exactly, and is
refused on a fresh construction (#3234). Where ``dissect_igmp_v3_report``
(``epan/dissectors/packet-igmp.c``) throws tells the two apart: past the message's length
the layout breaks, and inside it the capture cut it, which stays a short read, as tshark
5.0.0 ends each case of :data:`CUTS`. On its own the end of the data is a cut (#2880), so
there it stays one. ``dpkt`` is as unset, as DPKT 1.9.8 reads no group record.
``wireshark`` refuses where tshark ends the frame "Malformed Packet" and reads as unset
elsewhere. ``scapy`` reads and builds it silently, as :class:`TheInstalledScapyTests`
checks Scapy 2.8.0 does. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, HAS_SCAPY, mimic, skip_unless_pinned
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_igmpv3_report_additional_data_3452_unit import LEADING, record, report

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

#: The values that follow the RFC here.
UNSET = (None, 'dpkt')

#: Two records, the second with no source.
RECORD = record(1, 5, (1,))
EMPTY = record(4, 7)

#: The fields of the records, as :meth:`IGMPv3.make` takes them.
FIELDS = {
    LEADING: {'record_type': 4, 'multicast_address': '239.0.0.3', 'sources': ['10.0.0.2'], 'aux_data': b'AUX!'},
    RECORD: {'record_type': 1, 'multicast_address': '239.0.0.5', 'sources': ['10.0.0.1']},
    EMPTY: {'record_type': 4, 'multicast_address': '239.0.0.7'},
}


def head(group: int, sources: int = 0, words: int = 0) -> bytes:
    """A record's 8 octets ahead of its sources, counting ``sources`` and ``words`` of Auxiliary Data."""
    return bytes([1, words]) + sources.to_bytes(2, 'big') + bytes([239, 0, 0, group])


def groups(count: int) -> str:
    """The Number of Group Records ``count`` reported."""
    return f'num_group_records: {count} group record(s)'


def sources(count: int) -> str:
    """A Number of Sources ``count`` reported."""
    return f'num_sources: {count} source(s)'


def words(count: int) -> str:
    """An Aux Data Len ``count`` reported."""
    return f'aux_data_len: {count} word(s) of Auxiliary Data'


#: The records a message holds whole, the count, the octets past them, the records read, the
#: Report's payload, and the count reported: none past them, too few for a record's 8 octets
#: ahead of its sources, and a record whose sources, a source of which, or whose Auxiliary Data
#: the message ends inside; the issue's two records of three first.
PAST = (
    ((RECORD, EMPTY), 3, b'', 2, b'', groups(3)),
    ((RECORD,), 2, b'', 1, b'', groups(2)),
    ((RECORD,), 2, b'A', 1, b'A', groups(2)),
    ((RECORD,), 2, bytes(7), 1, bytes(7), groups(2)),
    ((), 1, b'', 0, b'', groups(1)),
    ((), 1, b'ABCDEFG', 0, b'ABCDEFG', groups(1)),
    ((RECORD,), 2, head(9, sources=5), 2, b'', sources(5)),
    ((RECORD,), 2, head(9, sources=5) + bytes([10, 0, 0, 3]) + b'AB', 2, b'AB', sources(5)),
    ((), 1, head(9, sources=5) + bytes([10, 0, 0, 3]), 1, b'', sources(5)),
    ((), 1, head(9, words=2) + b'ABCD', 1, b'', words(2)),
    ((RECORD,), 2, head(9, words=1), 2, b'', words(1)),
    ((LEADING, RECORD), 4, b'', 2, b'', groups(4)),
    ((RECORD,), 0xFFFF, b'', 1, b'', groups(0xFFFF)),
    ((), 1, head(9, sources=2) + bytes([10, 0, 0, 1]), 1, b'', sources(2)),
    ((), 1, head(9, sources=1, words=1) + bytes([10, 0, 0, 3]) + b'AB', 1, b'', words(1)),
    ((), 1, head(9, words=2), 1, b'', words(2)),
    ((RECORD,), 3, head(9, sources=2) + bytes([10, 0, 0, 1, 10]), 2, b'\x0a', sources(2)),
    ((EMPTY,), 2, bytes(6), 1, bytes(6), groups(2)),
)

#: A message of :data:`PAST`, the octets of it captured, and whether tshark 5.0.0 ends the frame
#: "Malformed Packet", the first field of a record counted that the capture does not hold
#: running past the message, as measured.
CUTS = (
    (PAST[1], 8, False), (PAST[1], 12, False), (PAST[1], 16, False), (PAST[1], 19, False),
    (PAST[2], 20, False), (PAST[3], 20, False), (PAST[3], 23, False), (PAST[3], 24, True), (PAST[3], 26, True),
    (PAST[0], 20, False), (PAST[0], 24, False), (PAST[0], 27, False),
    (PAST[7], 28, False), (PAST[7], 32, True), (PAST[7], 33, True),
    (PAST[9], 12, False), (PAST[9], 16, True), (PAST[5], 9, False), (PAST[5], 12, True),
    (((LEADING, RECORD), 2, b''), 10, False), (((LEADING, RECORD), 2, b''), 30, False),
    (PAST[13], 12, False), (PAST[13], 16, False), (PAST[13], 19, False),
    (PAST[14], 16, False), (PAST[14], 19, False), (PAST[14], 20, True), (PAST[14], 21, True),
    (PAST[15], 12, False), (PAST[15], 15, False),
    (PAST[17], 8, False), (PAST[17], 12, False), (PAST[17], 16, False), (PAST[17], 19, False),
    (PAST[17], 20, True), (PAST[17], 21, True),
)


def message(case: 'tuple[Any, ...]') -> bytes:
    """The Report of a :data:`PAST` case."""
    heads, count, tail = case[:3]
    return report(*heads, count=count, tail=tail)


def past(problem: str, length: int) -> str:
    """What ``problem`` past a message of ``length`` octets is warned of or refused with."""
    return f'IGMPv3: [TypeNo 34] invalid {problem} run past the {length} octet(s) of the message'


def once(problem: str, length: int) -> 'list[str]':
    """:func:`past` warned of once, on the ``pcapkit`` logger and then through :mod:`warnings`."""
    return [f'logged: {past(problem, length)}', f'warned: {past(problem, length)}']


def flagged(messages: 'list[str]') -> 'list[str]':
    """The ``messages`` reporting a count past the message."""
    return [each for each in messages if 'octet(s) of the message' in each]


def scapy_reads(case: 'tuple[Any, ...]') -> 'tuple[int, bytes]':
    """The records and payload of ``case`` under ``scapy``: a record the message ends inside a source
    of is a ``Raw`` to Scapy 2.8.0, the Report's payload to pcapkit, and so are the octets of
    Auxiliary Data it holds, of which Scapy reads none (#3459)."""
    heads, _, tail, kept, payload, problem = case
    if problem.startswith('num_sources') and payload:
        return len(heads), tail
    if problem.startswith('aux_data_len'):
        return kept, tail[8 + 4 * int.from_bytes(tail[2:4], 'big'):]
    return kept, payload


class ReportCountPastTheRecordsTests(unittest.TestCase):
    """A Report's records past the message under each value, and the capture cut they are told from."""

    def read(self, raw: bytes, *, framed: bool, captured: 'Optional[int]' = None) -> 'tuple[Any, Any, list[str]]':
        """``raw`` read as IGMP, on its own or behind IPv4, cut to ``captured`` octets, and its reports."""
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = None
        with reported() as messages:
            if framed:
                frame = wire.ipv4(raw, proto=2)[:None if captured is None else 20 + captured]
                packet = IPv4(io.BytesIO(frame), len(frame))
                layer = packet.payload
            else:
                layer = IGMP(io.BytesIO(raw), len(raw))
        return packet, layer, messages

    def rebuilds(self, packet: 'Any', layer: 'Any', raw: bytes, expected: 'list[str]') -> None:
        """``layer`` rebuilds as ``raw`` and ``packet`` as its frame, each reporting ``expected``."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = IGMPv3.from_data(data)
            self.assertEqual((bytes(again).hex(), messages), (raw.hex(), expected))
        with reported():
            self.assertEqual(IGMPv3.from_data(layer.info).info, layer.info)
        if packet is not None:
            with reported() as messages:
                again = IPv4.from_data(packet.info)
            self.assertEqual((bytes(again).hex(), messages), (bytes(packet).hex(), expected))

    def test_a_parse_warns_once_and_reads_the_records_the_message_holds(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for value in (*UNSET, 'scapy'):
            for case in PAST:
                heads, count, tail, kept, payload, problem = case
                raw = message(case)
                with self.subTest(mimic=value, records=len(heads), count=count, tail=tail.hex()), mimic(value):
                    packet, layer, messages = self.read(raw, framed=True)
                    self.assertIsInstance(layer, IGMPv3)
                    # one warning, of the field the message ends inside, and none that the packet
                    # length runs negative; Scapy flags none
                    expected = [] if value == 'scapy' else once(problem, len(raw))
                    self.assertEqual(messages, expected)
                    info = layer.info
                    self.assertIsNone(info.get('__short_read__'))
                    if value == 'scapy':
                        kept, payload = scapy_reads(case)
                    self.assertEqual((info.num_group_records, len(info.records)), (count, kept))
                    self.assertEqual((layer.payload.data.hex(), info.length), (payload.hex(), len(raw) - len(payload)))
                    self.rebuilds(packet, layer, raw, messages)

    def test_the_record_the_message_ends_inside_holds_what_it_holds(self) -> None:
        # as #3433 has an MLDv2 record: its whole sources, and its Auxiliary Data the message holds
        for value in (*UNSET, 'scapy'):
            for tail, held, aux in ((head(9, sources=5) + bytes([10, 0, 0, 3]) + b'AB', 1, b''),
                                    (head(9, sources=2), 0, b''),
                                    (head(9, sources=1, words=2) + bytes([10, 0, 0, 3]) + b'ABCDE', 1, b'ABCDE'),
                                    (head(9, words=1), 0, b'')):
                raw = report(RECORD, count=2, tail=tail)
                with self.subTest(mimic=value, tail=tail.hex()), mimic(value):
                    last = self.read(raw, framed=True)[1].info.records[-1]
                    if value == 'scapy' and held < int.from_bytes(tail[2:4], 'big') and len(tail[8:]) % 4:
                        # a Raw among Scapy 2.8.0's records, so no record here
                        self.assertEqual(last.multicast_address.packed, bytes([239, 0, 0, 5]))
                        continue
                    # Scapy 2.8.0 reads no Auxiliary Data (#3459)
                    expected = b'' if value == 'scapy' else aux
                    self.assertEqual((last.num_sources, len(last.sources), last.aux_data_len, last.aux_data),
                                     (int.from_bytes(tail[2:4], 'big'), held, tail[1], expected))

    def test_on_its_own_the_end_of_the_data_is_a_cut(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        # a count past what an IP payload holds is refused on its own (#2711)
        for case in (case for case in PAST if case[1] < 0xFFFF):
            heads, count, tail, *_ = case
            raw = report(*heads, count=count, tail=tail)
            for value in (*UNSET, 'scapy'):
                with self.subTest(mimic=value, records=len(heads), count=count, tail=tail.hex()), mimic(value):
                    _, layer, messages = self.read(raw, framed=False)
                    self.assertIsInstance(layer, IGMPv3)
                    self.assertEqual(flagged(messages), [])
                    if value == 'scapy' and case[5].startswith('aux_data_len'):
                        # Scapy 2.8.0 reads no Auxiliary Data, so the data ends inside no field (#3459)
                        self.assertIsNone(layer.info.get('__short_read__'))
                        self.assertEqual(layer.payload.data, scapy_reads(case)[1])
                        continue
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    # the octets past the records the message holds are a record cut short
                    self.assertEqual(len(layer.info.records), len(heads) + bool(tail))
                    self.rebuilds(None, layer, raw, [])

    def test_wireshark_refuses_it(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for case in PAST:
            heads, count, tail, _, _, problem = case
            raw = message(case)
            with self.subTest(records=len(heads), count=count, tail=tail.hex()), mimic('wireshark'):
                # on its own the data is the message, but past what an IP payload holds (#2711)
                if count < 0xFFFF:
                    with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(past(problem, len(raw)))}$'):
                        IGMP(io.BytesIO(raw), len(raw))
                # behind IPv4, a handled refusal: the octets kept, quietly
                _, layer, messages = self.read(raw, framed=True)
                self.assertEqual(messages, [])
                self.assertNotIsInstance(layer, IGMPv3)
                self.assertEqual(bytes(layer).hex(), raw.hex())

    def test_wireshark_refuses_a_cut_on_its_own_inside_a_record_counted(self) -> None:
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.utilities.exceptions import ProtocolError

        # on its own the data is the message, so a cut inside a record counted leaves its field past the
        # message; one inside the 8 octets ahead of the records is a cut, and one past the records less
        # Additional Data
        raw = report(LEADING, RECORD, tail=b'ABCD')
        records = range(8, 8 + len(LEADING) + len(RECORD))
        # the field each cut ends inside: LEADING's 8 octets, source and Auxiliary Data, then RECORD's
        fields = ((16, groups(2)), (20, sources(1)), (24, words(1)), (32, groups(2)), (36, sources(1)))
        for cut in range(4, len(raw)):
            part = raw[:cut]
            with self.subTest(cut=cut), mimic('wireshark'), reported():
                if cut in records:
                    problem = next(name for stop, name in fields if cut < stop)
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(past(problem, cut))}$'):
                        IGMP(io.BytesIO(part), cut)
                else:
                    layer = IGMP(io.BytesIO(part), cut)
                    self.assertEqual(layer.info.get('__short_read__') is not None, cut < 8)
                    self.assertEqual(bytes(layer.payload), raw[records.stop:cut])

    def test_a_cut_another_value_read_rebuilds_as_read_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        # the cuts ``wireshark`` refuses, on their own inside a record counted and behind IPv4 where tshark
        # ends the frame "Malformed Packet", read under another value: a rebuild reads them as their parse did
        raw = report(LEADING, RECORD, tail=b'ABCD')
        own = [(raw, cut, False) for cut in range(8, 8 + len(LEADING) + len(RECORD))]
        framed = [(message(case), captured, True) for case, captured, malformed in CUTS if malformed]
        for whole, captured, behind in own + framed:
            part = whole[:captured]
            for value in UNSET:
                with self.subTest(message=whole.hex(), captured=captured, framed=behind, mimic=value):
                    with mimic(value):
                        layer = self.read(whole if behind else part, framed=behind,
                                          captured=captured if behind else None)[1]
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    for data in (layer.info, layer.info.to_dict()):
                        with mimic('wireshark'), reported() as messages:
                            again = IGMPv3.from_data(data)
                        self.assertEqual((bytes(again).hex(), messages), (part.hex(), []))

    def test_a_capture_cut_stays_a_short_read(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for case, captured, _ in CUTS:
            raw = message(case)
            part = raw[:captured]
            for value in (*UNSET, 'scapy'):
                with self.subTest(message=raw.hex(), captured=captured, mimic=value), mimic(value):
                    packet, layer, messages = self.read(raw, framed=True, captured=captured)
                    self.assertIsInstance(layer, IGMPv3)
                    # the capture ends inside the message, its records past it or not
                    self.assertEqual(flagged(messages), [])
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    with reported() as rebuilt:
                        again = IGMPv3.from_data(layer.info)
                    self.assertEqual((bytes(again).hex(), rebuilt), (part.hex(), []))
                    # octets too few for a record, cut, read on their own as a record cut short (#2880)
                    if len(case[2]) >= 8 or captured <= 8 + sum(map(len, case[0])):
                        self.assertEqual(again.info, layer.info)
                    with reported() as rebuilt:
                        frame = type(packet).from_data(packet.info)
                    self.assertEqual((bytes(frame).hex(), set(rebuilt)), (bytes(packet).hex(), set(messages)))

    def test_wireshark_ends_where_the_first_field_not_held_does(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for case, captured, malformed in CUTS:
            raw = message(case)
            with self.subTest(message=raw.hex(), captured=captured):
                with mimic(None):
                    _, unset, _ = self.read(raw, framed=True, captured=captured)
                with mimic('wireshark'):
                    packet, layer, messages = self.read(raw, framed=True, captured=captured)
                    self.assertEqual(flagged(messages), [])
                    self.assertEqual(isinstance(layer, IGMPv3), not malformed)
                    if malformed:
                        # a handled refusal: the octets kept, quietly
                        self.assertEqual((bytes(layer).hex(), messages), (raw[:captured].hex(), []))
                        continue
                    self.assertEqual(layer.info, unset.info)
                    with reported() as rebuilt:
                        again = IGMPv3.from_data(layer.info)
                    self.assertEqual((bytes(again).hex(), rebuilt), (raw[:captured].hex(), []))
                    # and inside the frame rebuilt, which reads the payload made
                    with reported() as rebuilt:
                        frame = type(packet).from_data(packet.info)
                    self.assertEqual((bytes(frame).hex(), set(rebuilt)), (bytes(packet).hex(), set(messages)))

    def test_a_fresh_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for case in PAST:
            heads, count, tail, _, _, problem = case
            raw = message(case)
            fields = {'type': 0x22, 'records': [FIELDS[each] for each in heads], 'num_group_records': count,
                      'payload': tail}
            # unset, any payload is refused as Additional Data first (#3452), and LEADING's Auxiliary Data
            # before it (#3487)
            for value in (*UNSET, 'wireshark') if not tail else ('wireshark',):
                expected = past(problem, len(raw))
                if value in UNSET and LEADING in heads:
                    expected = 'IGMPv3: auxiliary data: 1 word(s) counted and 4 octet(s) given in a group record'
                with self.subTest(mimic=value, records=len(heads), count=count, tail=tail.hex()), mimic(value), \
                        reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(expected)}$'):
                        IGMPv3.from_fields(**fields)
            with self.subTest(mimic='scapy', records=len(heads), count=count, tail=tail.hex()), mimic('scapy'):
                with reported() as messages:
                    made = IGMPv3.from_fields(**fields)
                self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
        # parsed data given to a construction holds to the rule too
        for case in (PAST[0], PAST[13]):
            raw = message(case)
            with mimic(None):
                info = self.read(raw, framed=True)[1].info
            for value in (*UNSET, 'wireshark'):
                with self.subTest(mimic=value, given=raw.hex()), mimic(value), reported():
                    with self.assertRaisesRegex(ProtocolError, re.escape(past(case[5], len(raw)))):
                        IGMPv3.from_fields(type=0x22, records=info.records, num_group_records=info.num_group_records)

    def test_a_fresh_record_counting_sources_it_is_not_given_is_refused(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        # the sources counted past those given are no octets of the message
        raw = report(head(9, sources=2) + bytes([10, 0, 0, 1]))
        fields = {'type': 0x22, 'records': [{'record_type': 1, 'multicast_address': '239.0.0.9', 'num_sources': 2,
                                             'sources': ['10.0.0.1']}]}
        for value in (*UNSET, 'wireshark'):
            with self.subTest(mimic=value), mimic(value), reported():
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(past(sources(2), len(raw)))}$'):
                    IGMPv3.from_fields(**fields)
        with self.subTest(mimic='scapy'), mimic('scapy'):
            with reported() as messages:
                made = IGMPv3.from_fields(**fields)
            self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))

    def test_a_construction_fills_aux_data_out_and_a_rebuild_writes_it_as_read(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        # under ``wireshark`` a fresh construction fills Auxiliary Data out with zeros to its Aux Data Len,
        # given the octets or parsed ones a message ended inside, and under ``scapy`` writes those given
        # alone (#3459); its data model holds the zeros, so it rebuilds as made. Unset and under ``dpkt``,
        # a fresh construction with any is refused (#3487)
        raw = message(PAST[14])
        with mimic(None):
            info = self.read(raw, framed=True)[1].info
        fields = {'record_type': 1, 'multicast_address': '239.0.0.9'}
        for given, octets, zeros in (({**fields, 'aux_data_len': 2}, head(9, words=2), 8),
                                     ({**fields, 'aux_data_len': 1, 'aux_data': b'AB'}, head(9, words=1) + b'AB', 2),
                                     (info.records[0], PAST[14][2], 2)):
            for value in ('wireshark', 'scapy'):
                built = octets + bytes(0 if value == 'scapy' else zeros)
                with self.subTest(mimic=value, built=built.hex()), mimic(value):
                    with reported() as messages:
                        made = IGMPv3.from_fields(type=0x22, records=[given])
                        again = IGMPv3.from_data(made.info)
                    self.assertEqual((bytes(made).hex(), bytes(again).hex(), messages),
                                     (report(built).hex(), report(built).hex(), []))
                    self.assertEqual(made.info.records[0].aux_data, built[8 + 4 * built[3]:])
        # while the rebuild of that parse writes the octets it read; ``wireshark`` refuses the parse
        for value in (*UNSET, 'scapy'):
            with self.subTest(mimic=value, rebuilt=raw.hex()), mimic(value):
                with reported() as messages:
                    again = IGMPv3.from_data(info)
                self.assertEqual((bytes(again).hex(), messages),
                                 (raw.hex(), [] if value == 'scapy' else once(words(1), len(raw))))

    def test_a_count_the_payload_holds_is_built(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        # the payload holds the second record counted, which a parse reads as one
        raw = report(RECORD, EMPTY)
        for value in ('wireshark', 'scapy'):
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                made = IGMPv3.from_fields(type=0x22, records=[FIELDS[RECORD]], num_group_records=2, payload=EMPTY)
                self.assertEqual(bytes(made).hex(), raw.hex())
                _, layer, _ = self.read(bytes(made), framed=True)
                self.assertEqual((len(layer.info.records), layer.payload.data), (2, b''))
            self.assertEqual(messages, [])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads and builds a Report past the message as the ``scapy`` row has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_and_builds_it_silently(self) -> None:
        from scapy.layers.igmp import IGMPv3_MR, IGMPv3_MR_Group
        from scapy.layers.inet import IP
        from scapy.packet import Raw

        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        # Auxiliary Data too, of which Scapy 2.8.0 reads none, past the message or not (#3459)
        for case in PAST:
            heads, count, tail = case[:3]
            raw = message(case)
            frame = wire.ipv4(raw, proto=2)
            with self.subTest(records=len(heads), count=count, tail=tail.hex()), \
                    self.assertNoLogs('scapy', level='DEBUG'):
                theirs = IP(frame).payload
                self.assertIsInstance(theirs, IGMPv3_MR)
                self.assertEqual((theirs.numgrp, bytes(theirs).hex()), (count, raw.hex()))
                with mimic('scapy'), reported():
                    layer = IPv4(io.BytesIO(frame), len(frame)).payload
                ours = layer.info
                # the group records alike, and a Raw among Scapy's records the Report's payload here
                records = [item for item in theirs.records if isinstance(item, IGMPv3_MR_Group)]
                self.assertEqual([(item.rtype, item.auxdlen, item.numsrc, item.maddr,
                                   [str(each) for each in item.srcaddrs]) for item in records],
                                 [(each.record_type, each.aux_data_len, each.num_sources, str(each.multicast_address),
                                   [str(address) for address in each.sources]) for each in ours.records])
                self.assertEqual([each.aux_data for each in ours.records], [b''] * len(ours.records))
                raws = b''.join(item.load for item in theirs.records if isinstance(item, Raw))
                self.assertEqual(raws + bytes(theirs.payload), layer.payload.data)
                if not tail:
                    # and builds the count given, which pcapkit builds under ``scapy`` alone
                    built = IGMPv3_MR(numgrp=count, records=[IGMPv3_MR_Group(each) for each in heads])
                    with mimic('scapy'), reported() as messages:
                        made = IGMPv3.from_fields(type=0x22, records=[FIELDS[each] for each in heads],
                                                  num_group_records=count)
                    self.assertEqual((bytes(made).hex(), messages), (bytes(built).hex(), []))


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDpktTests(unittest.TestCase):
    """dpkt reads no group record, as the ``dpkt`` row has it."""

    def test_dpkt_reads_the_first_8_octets_alone(self) -> None:
        import dpkt

        for case in PAST:
            raw = message(case)
            with self.subTest(raw=raw.hex()):
                igmp = dpkt.ip.IP(wire.ipv4(raw, proto=2)).data
                self.assertIsInstance(igmp, dpkt.igmp.IGMP)
                self.assertEqual(igmp.data, raw[8:])


if __name__ == '__main__':
    unittest.main()
