# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an IGMPv3 group record has no Auxiliary Data, as in Scapy 2.8.0 (GitHub issue #3459).

RFC 3376 section 4.2.6 has a group record's Aux Data Len count the 32-bit words of Auxiliary
Data past its sources, which section 4.2.10 has a receiver ignore; every other value reads
them so, as ``dissect_v3_group_record`` (``epan/dissectors/packet-igmp.c``) does. Scapy
2.8.0's ``IGMPv3_MR_Group`` (``scapy/layers/igmp.py``) has ``auxdlen`` and no field for the
octets it counts, so it reads them as the next record ``numgrp`` counts, or past the last as
the Report's payload. Under ``scapy``, ``group_record_aux_data_length`` reads none, silently,
those the message ends inside too, and a rebuild is byte-exact. A construction writes
``aux_data_len`` as given and ``aux_data`` whole, filling no zeros out, as Scapy builds
``auxdlen`` and a record's payload past its sources. Where Scapy is installed, it reads and
builds each case as the mimic does, on the release CI pins alone (#3404). Every octet string
is built here, so this is the unit tier.

"""
from __future__ import annotations

import importlib.util
import io
import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_igmpv3_report_additional_data_3452_unit import LEADING, mimic, record, report
from tests.protocols.internet.test_igmpv3_report_count_past_records_3458_unit import head, once, words

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one process variable's switch at one site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values other than ``scapy``.
OTHERS = (None, 'dpkt', 'wireshark')

#: A word of Auxiliary Data, and a record with no Auxiliary Data, 239.0.0.5 from 10.0.0.1.
AUX = b'AUX!'
RECORD = record(1, 5, (1,))

#: The one source of a record of :data:`PAST` and :data:`BUILT`, 10.0.0.3.
SOURCE = bytes([10, 0, 0, 3])

#: Records whose Auxiliary Data the message ends inside, the octets of it the message holds, and
#: its Aux Data Len: two octets of one word, as #3459 asks, none of one, five of two, and a whole
#: record of four.
PAST = (
    (head(9, sources=1, words=1) + SOURCE + b'AB', b'AB', 1),
    (head(9, sources=1, words=1) + SOURCE, b'', 1),
    (head(9, words=2) + b'ABCDE', b'ABCDE', 2),
    (head(9, sources=1, words=4) + SOURCE + RECORD, RECORD, 4),
)

#: Reports whose records hold Auxiliary Data: past the last record, the issue's two records
#: with Additional Data or none, a record read from it, too few octets of it for a record, and
#: Auxiliary Data past the message, counting the next record or not.
CASES = tuple(
    [report(record(1, 5, (1,), aux)) for aux in (AUX, AUX * 2, RECORD, bytes(8))]
    + [report(LEADING, RECORD, tail=tail) for tail in (b'', b'A', b'ABC', b'ABCD', RECORD)]
    + [report(record(1, 3, (2,), aux), count=2) for aux in (RECORD, bytes(8), AUX, AUX * 3)]
    + [report(LEADING, count=2), report(LEADING, LEADING, LEADING)]
    + [report(octets, count=count) for octets, _, _ in PAST for count in (1, 2)]
)

#: Records built, as the keyword arguments of ``_make_group_record`` past the type, address
#: and sources: an Aux Data Len alone, with fewer octets, as many and more, octets it does not
#: count, none of a whole word, its maximum, and none.
BUILT = (
    {'aux_data_len': 2}, {'aux_data_len': 1, 'aux_data': b'AB'}, {'aux_data': AUX},
    {'aux_data_len': 1, 'aux_data': AUX * 2}, {'aux_data_len': 0, 'aux_data': AUX}, {'aux_data': b'AUX'},
    {'aux_data_len': 255}, {'aux_data_len': 0},
)


def fields(given: 'dict[str, Any]') -> 'dict[str, Any]':
    """The keyword arguments of a record of :data:`BUILT`, 239.0.0.9 from 10.0.0.3."""
    return dict(given, record_type=1, multicast_address='239.0.0.9', sources=['10.0.0.3'])


def built(given: 'dict[str, Any]') -> bytes:
    """The Report a record of :data:`BUILT` makes under ``scapy``: ``aux_data_len`` as given, or the
    whole words of ``aux_data``, and ``aux_data`` whole past the source."""
    aux = given.get('aux_data', b'')
    return report(head(9, sources=1, words=given.get('aux_data_len', len(aux) // 4)) + SOURCE + aux)


class ReadTestCase(unittest.TestCase):
    """Reading and rebuilding a Report."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, raw: bytes, *, framed: bool = True,
             captured: 'Optional[int]' = None) -> 'tuple[Any, Any, list[str]]':
        """``raw`` read as IGMP, behind IPv4 or on its own, cut to ``captured`` octets, and its reports."""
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

    def rebuilds(self, packet: 'Any', layer: 'Any', raw: bytes, expected: 'Optional[list[str]]' = None) -> None:
        """``layer`` rebuilds as ``raw`` and ``packet`` as its frame, each reporting ``expected``."""
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = IGMPv3.from_data(data)
            self.assertEqual((bytes(again).hex(), messages), (raw.hex(), expected or []))
        with reported():
            self.assertEqual(IGMPv3.from_data(layer.info).info, layer.info)
        if packet is not None:
            with reported() as messages:
                again = IPv4.from_data(packet.info)
            self.assertEqual((bytes(again).hex(), messages), (bytes(packet).hex(), expected or []))

    def silent(self, raw: bytes, framed: bool = True) -> 'Any':
        """``raw`` read under ``scapy``, with nothing reported, no cut and a byte-exact rebuild."""
        with mimic('scapy'):
            packet, layer, messages = self.read(raw, framed=framed)
            self.assertEqual(messages, [])
            self.assertIsNone(layer.info.get('__short_read__'))
            self.rebuilds(packet, layer, raw)
        # no record holds any
        self.assertEqual([each.aux_data for each in layer.info.records], [b''] * len(layer.info.records))
        return layer


class AuxDataTests(ReadTestCase):
    """A group record's Auxiliary Data, under each value."""

    def test_scapy_reads_the_next_record_from_the_first_ones(self) -> None:
        layer = self.silent(report(LEADING, RECORD))
        first, second = layer.info.records
        self.assertEqual((first.aux_data_len, first.sources), (1, (ipaddress.IPv4Address('10.0.0.2'),)))
        # its 8 octets ahead of its sources are ``AUX!`` and RECORD's first 4, and its sources RECORD's last 8
        self.assertEqual((second.record_type, second.aux_data_len, second.num_sources, second.multicast_address),
                         (0x41, 85, 0x5821, ipaddress.IPv4Address('1.0.0.1')))
        self.assertEqual(second.sources, tuple(map(ipaddress.IPv4Address, ('239.0.0.5', '10.0.0.1'))))
        self.assertEqual(layer.payload.data, b'')

    def test_scapy_reads_it_past_the_last_record_as_payload(self) -> None:
        for aux in (AUX, AUX * 2, RECORD):
            raw = report(record(1, 5, (1,), aux))
            for framed in (True, False):
                with self.subTest(aux=aux.hex(), framed=framed):
                    # on its own too, as nothing past the source is a field the data ends inside
                    layer = self.silent(raw, framed=framed)
                    self.assertEqual((layer.info.records[0].aux_data_len, len(layer.info.records)), (len(aux) // 4, 1))
                    self.assertEqual((layer.payload.data, layer.info.length), (aux, 20))

    def test_scapy_reads_a_whole_record_from_it(self) -> None:
        raw = report(record(1, 3, (2,), RECORD), count=2)
        layer = self.silent(raw)
        self.assertEqual(layer.info.records[0].aux_data_len, 3)
        # RECORD, as Scapy 2.8.0 reads it
        second = layer.info.records[1]
        self.assertEqual((second.record_type, second.aux_data_len, second.multicast_address, second.sources),
                         (1, 0, ipaddress.IPv4Address('239.0.0.5'), (ipaddress.IPv4Address('10.0.0.1'),)))
        # too few octets of it for a record counted are the Report's payload, as Additional Data is (#3452)
        layer = self.silent(report(record(1, 3, (2,), AUX), count=2))
        self.assertEqual((len(layer.info.records), layer.payload.data), (1, AUX))

    def test_scapy_reads_it_past_the_message_silently_as_payload(self) -> None:
        for octets, held, count in PAST:
            raw = report(octets)
            with self.subTest(raw=raw.hex(), mimic='scapy'):
                layer = self.silent(raw)
                self.assertEqual((layer.info.records[0].aux_data_len, layer.payload.data), (count, held))
            # where unset and ``dpkt`` keep them in it, and warn of it (#3458)
            for value in OTHERS[:2]:
                with self.subTest(raw=raw.hex(), mimic=value), mimic(value):
                    packet, layer, messages = self.read(raw)
                    self.assertEqual(messages, once(words(count), len(raw)))
                    self.assertEqual((layer.info.records[0].aux_data, layer.payload.data), (held, b''))
                    self.rebuilds(packet, layer, raw, messages)

    def test_scapy_reads_a_capture_cut_inside_it_as_a_cut_payload(self) -> None:
        message = report(record(1, 5, (1,), AUX * 2))
        # the record ends at octet 20, so the capture ends inside the octets past it
        for captured in range(21, len(message)):
            with self.subTest(captured=captured), mimic('scapy'):
                packet, layer, messages = self.read(message, captured=captured)
                self.assertEqual(messages, [])
                self.assertIsNotNone(layer.info.get('__short_read__'))
                self.assertEqual((layer.info.records[0].aux_data, layer.payload.data),
                                 (b'', (AUX * 2)[:captured - 20]))
                self.rebuilds(packet, layer, message[:captured])

    def test_the_others_read_words(self) -> None:
        for value in OTHERS:
            for count in (1, 2, 3):
                raw = report(record(4, 3, (2,), AUX * count), RECORD)
                with self.subTest(mimic=value, count=count), mimic(value):
                    packet, layer, messages = self.read(raw)
                    self.assertEqual(messages, [])
                    # RFC 3376 section 4.2.6: Aux Data Len counts 32-bit words
                    self.assertEqual([each.aux_data for each in layer.info.records], [AUX * count, b''])
                    self.assertEqual(layer.info.records[1].multicast_address, ipaddress.IPv4Address('239.0.0.5'))
                    self.rebuilds(packet, layer, raw)

    def test_scapy_builds_aux_data_len_as_given_and_aux_data_whole(self) -> None:
        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for given in BUILT:
            raw = built(given)
            with self.subTest(given=given), mimic('scapy'):
                with reported() as messages:
                    made = IGMPv3.from_fields(type=0x22, records=[fields(given)])
                self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))
                self.assertEqual(made.info.records[0].aux_data, given.get('aux_data', b''))
                # and parses back byte-exactly; with no octets past the source, as made
                packet, layer, _ = self.read(bytes(made))
                self.rebuilds(packet, layer, raw)
                if not given.get('aux_data'):
                    ours = made.info.records[0]
                    self.assertEqual([(each.aux_data_len, each.num_sources, each.aux_data)
                                      for each in layer.info.records],
                                     [(ours.aux_data_len, ours.num_sources, ours.aux_data)])
                    self.assertEqual(layer.payload.data, b'')


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads and builds each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes) -> 'tuple[list[tuple[Any, ...]], bytes]':
        """Scapy's group records, as their fields, and the octets past them: its ``Raw`` among them
        and past them."""
        from scapy.layers.igmp import IGMPv3_MR, IGMPv3_MR_Group
        from scapy.layers.inet import IP
        from scapy.packet import Raw

        message = IP(wire.ipv4(raw, proto=2)).payload
        assert isinstance(message, IGMPv3_MR)
        records = [(item.rtype, item.auxdlen, item.numsrc, ipaddress.IPv4Address(item.maddr),
                    tuple(map(ipaddress.IPv4Address, item.srcaddrs)))
                   for item in message.records if isinstance(item, IGMPv3_MR_Group)]
        raws = b''.join(item.load for item in message.records if isinstance(item, Raw))
        return records, raws + bytes(message.payload)

    def test_scapy_reads_each_case(self) -> None:
        for raw in CASES:
            with self.subTest(raw=raw.hex()), self.assertNoLogs('scapy', level='DEBUG'):
                records, payload = self.theirs(raw)
                layer = self.silent(raw)
                self.assertEqual(records, [(each.record_type, each.aux_data_len, each.num_sources,
                                            each.multicast_address, each.sources) for each in layer.info.records])
                self.assertEqual(payload.hex(), layer.payload.data.hex())

    def test_scapy_builds_each_case(self) -> None:
        from scapy.layers.igmp import IGMPv3_MR, IGMPv3_MR_Group
        from scapy.packet import Raw

        from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3

        for given in BUILT:
            aux = given.get('aux_data', b'')
            group = IGMPv3_MR_Group(rtype=1, auxdlen=given.get('aux_data_len', len(aux) // 4), maddr='239.0.0.9',
                                    srcaddrs=['10.0.0.3'])
            with self.subTest(given=given), mimic('scapy'), reported():
                made = IGMPv3.from_fields(type=0x22, records=[fields(given)])
                theirs = IGMPv3_MR(records=[group / Raw(aux) if aux else group])
                self.assertEqual(bytes(made).hex(), bytes(theirs).hex())


if __name__ == '__main__':
    unittest.main()
