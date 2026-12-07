# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an MLDv2 record's Aux Data Len counts octets, as Scapy 2.8.0 does (GitHub issue #3435).

RFC 9777 section 5.2.7 counts a multicast address record's Aux Data Len in 32-bit words, and
so does ``dissect_mldrv2`` (``epan/dissectors/packet-icmpv6.c``). Scapy 2.8.0's
``ICMPv6MLDMultAddrRec`` (``scapy/layers/inet6.py``) sizes its ``auxdata``, a ``StrLenField``,
by ``auxdata_len``, a ``FieldLenField`` of ``length_of="auxdata"``: it counts octets, reads at
most those the message holds, and leaves the rest to the next record or a ``Raw``. Under
``scapy``, ``mldv2_aux_data_length`` reads it so, silently, the octets past it the next record
or the Report's ``data`` as ``MLDv2RecordField`` has it, and a construction builds the
``aux_data`` given and counts it in octets. Every other value counts words. Auxiliary Data
the capture cuts reads the octets captured (#3436). Where Scapy is installed, it reads and
builds each case as the mimic does, on the release CI pins alone (#3404). Every octet string
is built here.

"""
from __future__ import annotations

import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, ReadTestCase, mimic
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import record, report

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one process variable's switch at one site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The values other than ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: Four octets of Auxiliary Data.
AUX = b'AUXD'

#: Aux Data Len values read against :data:`AUX`: none of it, part, all, and one past the message.
LENGTHS = (0, 1, 3, 4, 5)

#: Reports whose records hold Auxiliary Data: one record, two, Number of Records short of or
#: past the records, a count past the sources, and Auxiliary Data past the message.
CASES = tuple(
    [report(record(1, SOURCE_1, length) + AUX) for length in (*LENGTHS, 255)]
    + [report(record(1, SOURCE_1, length) + AUX[:length], record(1, SOURCE_2, length) + AUX[:length])
       for length in LENGTHS[:-1]]
    + [report(record(1, SOURCE_1, length) + AUX, record(1, SOURCE_2)) for length in LENGTHS]
    + [report(record(1, SOURCE_1), record(0, b'', length) + AUX) for length in LENGTHS]
    + [report(record(1, SOURCE_1, length) + AUX, count=count) for length in LENGTHS for count in (0, 2)]
    + [report(record(1, SOURCE_1, length) + AUX, record(1, SOURCE_2), count=1) for length in LENGTHS]
    + [report(record(2, SOURCE_1 + SOURCE_2[:8], length)) for length in (1, 7, 8, 9)]
)

#: Records built, as the keyword arguments of ``_make_address_record`` past the address and
#: sources: Auxiliary Data of no whole number of words, of one, a length given past or short of
#: it, and one without it.
BUILT = (
    {'aux_data': b'A'}, {'aux_data': b'AUX'}, {'aux_data': AUX}, {'aux_data': AUX * 2},
    {'aux_data_len': 4, 'aux_data': b'A'}, {'aux_data_len': 1, 'aux_data': AUX}, {'aux_data_len': 2},
    {'aux_data_len': 0, 'aux_data': b''}, {'aux_data': bytes(255)}, {'aux_data_len': 3, 'num_sources': 2},
)


class AuxDataLenTests(ReadTestCase):
    """A record's Aux Data Len, under each value."""

    def framed(self, raw: bytes) -> 'tuple[Any, list[str]]':
        """``raw`` read behind IPv6, which rebuilds as its frame, and what the read reported."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(raw, len(raw))
        with reported() as messages:
            packet = IPv6(io.BytesIO(frame), len(frame))
        with reported() as rebuilt:
            self.assertEqual(bytes(IPv6.from_data(packet.info)).hex(), frame.hex())
        self.assertEqual(rebuilt, [])
        return packet.payload, messages

    def silent(self, raw: bytes) -> 'list[Any]':
        """``raw`` read framed and on its own, each with nothing reported, no cut and a byte-exact rebuild."""
        layers = []
        for framed in (True, False):
            with self.subTest(framed=framed):
                layer, messages = self.framed(raw) if framed else self.read(raw)
                self.assertEqual(messages, [])
                self.assertIsNone(layer.info.get('__short_read__'))
                self.rebuilds(layer, raw)
                layers.append(layer)
        self.assertEqual(layers[0].info, layers[1].info)
        return layers

    def test_scapy_counts_octets(self) -> None:
        for length in LENGTHS:
            raw = report(record(1, SOURCE_1, length) + AUX)
            with self.subTest(length=length), mimic('scapy'):
                info = self.silent(raw)[0].info
                # the record holds as many octets as it counts, up to the message's end
                self.assertEqual((info.records[0].aux_data_len, info.records[0].aux_data), (length, AUX[:length]))
                # and the rest is the Report's data, where Scapy leaves its Raw
                self.assertEqual(info.data, AUX[length:])

    def test_scapy_counts_octets_in_each_record(self) -> None:
        for length in LENGTHS[:-1]:
            raw = report(record(1, SOURCE_1, length) + AUX[:length], record(1, SOURCE_2, length) + AUX[:length])
            with self.subTest(length=length), mimic('scapy'):
                info = self.silent(raw)[0].info
                self.assertEqual([each.aux_data for each in info.records], [AUX[:length]] * 2)
                self.assertEqual(info.data, b'')
        # past one record's octets, the next is read where Scapy reads it, from the octets left
        raw = report(record(1, SOURCE_1, 1) + AUX, record(0, b'', 1) + b'!')
        with mimic('scapy'):
            info = self.silent(raw)[0].info
        second = 8 + 36 + 1
        self.assertEqual((info.records[0].aux_data, info.records[1].aux_data_len), (b'A', raw[second + 1]))
        self.assertEqual(info.records[1].num_sources, int.from_bytes(raw[second + 2:second + 4], 'big'))
        self.assertEqual(info.records[1].multicast_address, ipaddress.IPv6Address(raw[second + 4:second + 20]))

    def test_scapy_ends_the_records_where_number_of_records_does(self) -> None:
        raw = report(record(1, SOURCE_1, 1) + AUX, record(1, SOURCE_2), count=1)
        with mimic('scapy'):
            info = self.silent(raw)[0].info
        self.assertEqual((len(info.records), info.data), (1, AUX[1:] + record(1, SOURCE_2)))
        # fewer than the 20 octets ahead of a record's sources are data, and no cut
        for count in (2, 0):
            raw = report(record(1, SOURCE_1, 1) + AUX, count=count)
            with self.subTest(count=count), mimic('scapy'):
                info = self.silent(raw)[0].info
                self.assertEqual(info.data, raw[8:] if count == 0 else AUX[1:])
                self.assertEqual(len(info.records), min(count, 1))

    def test_scapy_reads_one_past_the_message_silently(self) -> None:
        for leading in (b'', record(1, SOURCE_1)):
            for length in (5, 9, 255):
                raw = report(*filter(None, (leading, record(1, SOURCE_2, length) + AUX)))
                with self.subTest(leading=bool(leading), length=length), mimic('scapy'):
                    info = self.silent(raw)[0].info
                    self.assertEqual((info.records[-1].aux_data_len, info.records[-1].aux_data), (length, AUX))
                    self.assertEqual(info.data, b'')

    def test_scapy_reads_a_capture_cut_as_the_octets_captured(self) -> None:
        message = report(record(1, SOURCE_1, 4) + AUX)
        for captured in range(45, len(message)):
            with self.subTest(captured=captured), mimic('scapy'):
                layer, messages = self.read(message[:captured], framed=True, declared=len(message))
                self.assertEqual(messages, [])
                self.assertIsNotNone(layer.info.get('__short_read__'))
                # as Scapy 2.8.0 reads them, with no zeros filled out past them (#3436)
                self.assertEqual(layer.info.records[0].aux_data, AUX[:captured - 44])
                self.rebuilds(layer, message[:captured])

    def test_the_others_count_words(self) -> None:
        for value in OTHERS:
            for length in (0, 1, 2):
                raw = report(record(1, SOURCE_1, length) + AUX * length, record(1, SOURCE_2))
                with self.subTest(mimic=value, length=length), mimic(value):
                    info = self.silent(raw)[0].info
                    # RFC 9777 section 5.2.7: Aux Data Len counts 32-bit words
                    self.assertEqual([each.aux_data for each in info.records], [AUX * length, b''])
                    self.assertEqual(info.data, b'')

    def test_scapy_builds_octets(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for fields in BUILT:
            given = dict(fields, multicast_address='ff02::1:3', sources=[SOURCE_1])
            aux = fields.get('aux_data', b'')
            for data in (b'', b'tail'):
                raw = report(record(fields.get('num_sources', 1), SOURCE_1, fields.get('aux_data_len', len(aux))) + aux)
                with self.subTest(fields=fields, data=data), mimic('scapy'), reported() as messages:
                    made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                              body={'flags': 0x8000, 'records': [given], 'data': data})
                    self.assertEqual(bytes(made).hex(), (raw + data).hex())
                    # and parses back byte-exactly
                    layer, _ = self.read(bytes(made))
                    self.rebuilds(layer, raw + data)
                self.assertEqual(messages, [])

    def test_scapy_refuses_what_aux_data_len_cannot_count(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        given = {'multicast_address': 'ff02::1:3', 'aux_data': bytes(256)}
        with mimic('scapy'), reported(), self.assertRaisesRegex(ProtocolError, 'invalid aux_data_len: 256$'):
            ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body={'flags': 0x8000, 'records': [given]})

    def test_the_others_build_words(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in OTHERS:
            with self.subTest(mimic=value), mimic(value), reported():
                made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body={
                    'flags': 0x8000, 'records': [{'multicast_address': 'ff02::1:3', 'aux_data': AUX * 2}]})
                self.assertEqual(bytes(made).hex(), report(record(0, b'', 2) + AUX * 2).hex())
                with self.assertRaisesRegex(ProtocolError, re.escape('3 octets are no whole number of 32-bit words')):
                    ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body={
                        'flags': 0x8000, 'records': [{'multicast_address': 'ff02::1:3', 'aux_data': b'AUX'}]})


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads and builds each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def theirs(self, raw: bytes) -> 'tuple[list[tuple[Any, ...]], bytes]':
        """Scapy's records Number of Records counts, as their fields, and the octets past them."""
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLReport2, IPv6

        message = IPv6(mld_ipv6(raw, len(raw))).payload
        self.assertIsInstance(message, ICMPv6MLReport2)
        # each record carries the octets past it as its payload, as its ``default_payload_class`` has it
        records, octets = [], 8
        layer = message.records[0] if message.records else None  # type: Any
        while isinstance(layer, ICMPv6MLDMultAddrRec) and len(records) < message.records_number:
            records.append((layer.rtype, layer.auxdata_len, layer.sources_number, ipaddress.IPv6Address(layer.dst),
                            tuple(map(ipaddress.IPv6Address, layer.sources)), layer.auxdata))
            octets += len(bytes(layer)) - len(bytes(layer.payload))
            layer = layer.payload
        return records, raw[octets:]

    def test_scapy_reads_each_case(self) -> None:
        for raw in CASES:
            with self.subTest(raw=raw.hex()), mimic('scapy'):
                records, data = self.theirs(raw)
                layer, messages = self.read(raw, framed=True)
                self.assertEqual(messages, [])
                self.assertEqual(records, [(each.record_type, each.aux_data_len, each.num_sources,
                                            each.multicast_address, each.sources, each.aux_data)
                                           for each in layer.info.records])
                self.assertEqual(data.hex(), layer.info.data.hex())

    def test_scapy_builds_each_case(self) -> None:
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLReport2
        from scapy.packet import Raw

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        names = {'aux_data_len': 'auxdata_len', 'aux_data': 'auxdata', 'num_sources': 'sources_number'}
        for fields in BUILT:
            theirs = ICMPv6MLDMultAddrRec(rtype=1, dst='ff02::1:3', sources=[str(ipaddress.IPv6Address(SOURCE_1))],
                                          **{names[key]: value for key, value in fields.items()})
            given = dict(fields, multicast_address='ff02::1:3', sources=[SOURCE_1])
            with self.subTest(fields=fields), mimic('scapy'), reported():
                made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                          body={'flags': 0x8000, 'records': [given], 'data': b'tail'})
                message = ICMPv6MLReport2(cksum=0xabcd, reserved=0x8000, records=[theirs]) / Raw(b'tail')
                self.assertEqual(bytes(made).hex(), bytes(message).hex())


if __name__ == '__main__':
    unittest.main()
