# -*- coding: utf-8 -*-
"""An MLDv2 Report's Additional Data reads into its ``data``, with no phantom record (GitHub issue #3434).

RFC 9777 section 5.2.12 has a receiver ignore the octets past a Report's last record, so
``MLDv2RecordField`` ends the records at those Number of Records counts, and inside a frame
before one whose 20 octets ahead of its sources the message ends inside: no record is read
from either. Unset, ``dpkt`` and ``scapy`` read those octets silently into the Report's
``data``, whatever their length, and rebuild them byte-exactly, though a fresh construction
with them is refused unset and under ``dpkt``, as a sender includes none (#3453).
``wireshark`` warns of them through ``nonconforming`` on a parse and a rebuild, and refuses
a fresh construction with them (#3453), where ``dissect_mldrv2``
(``epan/dissectors/packet-icmpv6.c``), reading records to the end of the message whatever
the count, ends the frame "Malformed Packet", as tshark 5.0.0 ends each case :data:`TAILS`
marks so; it builds whole records. Scapy 2.8.0 reads 20 octets or more past the last record
a Report counts, where it counts one, as a further record, which pcapkit keeps as ``data``,
as ``TheInstalledScapyTests`` checks. A capture cut stays a short read. Every case builds
its own octets, so this is the unit tier.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import (LEADING, LEADING_OCTETS, leading,
                                                                                  record, report)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC``.
VALUES = (None, 'dpkt', 'wireshark', 'scapy')

#: The values that read Additional Data silently.
SILENT = (None, 'dpkt', 'scapy')

#: Additional Data, and whether tshark 5.0.0 ends the frame "Malformed Packet" behind any of
#: :data:`HEADS`, as a record ``dissect_mldrv2`` reads from it runs past the message.
TAILS = (
    (b'A', True), (b'ABC', True), (b'ABCD', True), (bytes(range(0x41, 0x54)), True),
    (bytes(range(0x41, 0x55)), True), (bytes(23), True), (record(0, b'', 1) + b'AU', True),
    (bytes(20), False), (bytes(40), False), (record(1, SOURCE_2), False), (record(0, b'', 1) + b'AUX!', False),
)

#: The records ahead of it: none, one, and two, the first with a word of Auxiliary Data.
HEADS = ((), (record(1, SOURCE_1),), (LEADING, record(1, SOURCE_1)))

#: Octets left past the records present, too few for the next one counted, in which tshark
#: 5.0.0 ends each frame "Malformed Packet".
LEFT = (b'A', b'abc', bytes(19))


def ahead(records: 'tuple[bytes, ...]', value: 'Optional[str]') -> 'tuple[bytes, ...]':
    """``records``, :data:`LEADING` among them as ``value`` counts its Aux Data Len (#3435)."""
    return tuple(leading(value) if each == LEADING else each for each in records)


def additional(octets: int, records: int) -> str:
    """What ``wireshark`` warns of ``octets`` of Additional Data past ``records`` records."""
    return (f'ICMPv6: [TypeNo 143] additional data: {octets} octet(s) past the {records} record(s) '
            'are no whole number of records')


def once(message: str) -> 'list[str]':
    """``message`` warned of once, on the ``pcapkit`` logger and then through :mod:`warnings`."""
    return [f'logged: {message}', f'warned: {message}']


class AdditionalDataTests(unittest.TestCase):
    """Additional Data and a count past the records present, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, raw: bytes, *, framed: bool, declared: 'Optional[int]' = None) -> 'tuple[Any, Any, list[str]]':
        """``raw`` read as ICMPv6, on its own or behind IPv6 declaring ``declared`` octets, and its reports."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        packet = None
        with reported() as messages:
            if framed:
                frame = mld_ipv6(raw, len(raw) if declared is None else declared)
                packet = IPv6(io.BytesIO(frame), len(frame))
                layer = packet.payload
            else:
                layer = ICMPv6(io.BytesIO(raw), len(raw))
        self.assertIsInstance(layer, ICMPv6)
        return packet, layer, messages

    def rebuilds(self, packet: 'Any', layer: 'Any', raw: bytes, expected: 'list[str]') -> None:
        """``layer`` rebuilds as ``raw``, and ``packet`` as its frame, each reporting ``expected``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = ICMPv6.from_data(data)
            self.assertEqual(bytes(again).hex(), raw.hex())
            self.assertEqual(messages, expected)
        with reported():
            self.assertEqual(ICMPv6.from_data(layer.info).info, layer.info)
        if packet is not None:
            with reported() as messages:
                again = IPv6.from_data(packet.info)
            self.assertEqual(bytes(again).hex(), bytes(packet).hex())
            self.assertEqual(set(messages), set(expected))

    def test_it_reads_silently_into_data(self) -> None:
        for value in SILENT:
            for heads in HEADS:
                for tail, _ in TAILS:
                    raw = report(*ahead(heads, value)) + tail
                    for framed in (True, False):
                        with self.subTest(mimic=value, records=len(heads), tail=tail.hex(), framed=framed), \
                                mimic(value):
                            packet, layer, messages = self.read(raw, framed=framed)
                            self.assertEqual(messages, [])
                            info = layer.info
                            # RFC 9777 section 5.2.12: the octets past the records counted, no record of them
                            self.assertEqual((info.num_records, len(info.records)), (len(heads), len(heads)))
                            self.assertEqual(info.data.hex(), tail.hex())
                            self.assertIsNone(info.get('__short_read__'))
                            self.rebuilds(packet, layer, raw, [])

    def test_wireshark_warns_where_its_records_run_past_the_message(self) -> None:
        for heads in HEADS:
            for tail, malformed in TAILS:
                raw = report(*heads) + tail
                expected = once(additional(len(tail), len(heads))) if malformed else []
                for framed in (True, False):
                    with self.subTest(records=len(heads), tail=tail.hex(), framed=framed), mimic('wireshark'):
                        packet, layer, messages = self.read(raw, framed=framed)
                        self.assertEqual(messages, expected)
                        self.assertEqual((len(layer.info.records), layer.info.data), (len(heads), tail))
                        self.rebuilds(packet, layer, raw, expected)

    def test_a_construction_is_built_silently_under_wireshark_and_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        fields = [{'record_type': 4, 'aux_data': b'AUX!', 'multicast_address': 'ff02::1:3', 'sources': [SOURCE_2]},
                  {'multicast_address': 'ff02::1:3', 'sources': [SOURCE_1]}]
        # unset and ``dpkt`` refuse it, and ``wireshark`` where it ends the frame "Malformed Packet", as
        # the #3453 module checks
        for value in ('wireshark', 'scapy'):
            for tail, malformed in TAILS:
                if value == 'wireshark' and malformed:
                    continue
                raw = report(leading(value), record(1, SOURCE_1)) + tail
                with self.subTest(mimic=value, tail=tail.hex()), mimic(value), reported() as messages:
                    made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                              body={'flags': 0x8000, 'records': fields, 'data': tail})
                self.assertEqual(bytes(made).hex(), raw.hex())
                self.assertEqual((made.info.data, messages), (tail, []))

    def test_a_count_past_the_records_present_reads_no_phantom_record(self) -> None:
        for heads in HEADS[1:]:
            for extra in (1, 2):
                for left in LEFT:
                    for value in SILENT:
                        raw = report(*ahead(heads, value), count=len(heads) + extra) + left
                        with self.subTest(records=len(heads), extra=extra, left=left.hex(), mimic=value), \
                                mimic(value):
                            packet, layer, messages = self.read(raw, framed=True)
                            # the record counted is no Additional Data: unset and ``dpkt`` warn of its
                            # count and ``scapy`` reads it silently; ``wireshark`` is the #3444 module's
                            self.assertFalse([message for message in messages
                                              if 'packet length' in message or 'additional data' in message])
                            if value == 'scapy':
                                self.assertEqual(messages, [])
                            info = layer.info
                            self.assertEqual((info.num_records, len(info.records)), (len(heads) + extra, len(heads)))
                            self.assertEqual(info.data.hex(), left.hex())
                            self.assertIsNone(info.get('__short_read__'))
                            self.rebuilds(packet, layer, raw, messages)
                    # on its own the end of the data is a cut, inside the record it ends (#2880), but where
                    # Scapy reads the octets as a Raw
                    for value in (None, 'scapy'):
                        raw = report(*ahead(heads, value), count=len(heads) + extra) + left
                        with self.subTest(records=len(heads), extra=extra, left=left.hex(), framed=False,
                                          mimic=value), mimic(value):
                            _, layer, messages = self.read(raw, framed=False)
                            self.assertEqual(messages, [])
                            cut = value is None
                            self.assertEqual(len(layer.info.records), len(heads) + cut)
                            self.assertEqual(layer.info.get('__short_read__') is not None, cut)
                            self.assertEqual(layer.info.data, b'' if cut else left)
                            self.rebuilds(None, layer, raw, [])

    def test_a_capture_cut_inside_it_stays_a_short_read(self) -> None:
        for tail, _ in TAILS:
            message = report(record(1, SOURCE_1)) + tail
            # the records end at octet 44, so the capture ends inside the data
            for captured in range(45, len(message)):
                for value in VALUES:
                    with self.subTest(tail=tail.hex(), captured=captured, mimic=value), mimic(value):
                        packet, layer, messages = self.read(message[:captured], framed=True, declared=len(message))
                        self.assertEqual(messages, [])
                        info = layer.info
                        self.assertEqual(len(info.records), 1)
                        self.assertEqual(info.data.hex(), tail[:captured - 44].hex())
                        self.assertIsNotNone(info.get('__short_read__'))
                        self.rebuilds(packet, layer, message[:captured], [])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads the octets past the records as the ``scapy`` row has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes) -> 'tuple[list[bytes], bytes]':
        """Scapy's records, each as built, and the octets it leaves as ``Raw``."""
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLReport2, IPv6
        from scapy.packet import Raw

        message = IPv6(mld_ipv6(raw, len(raw))).payload
        assert isinstance(message, ICMPv6MLReport2)
        # each record carries the octets past it as its payload, as its ``default_payload_class`` has it
        records = []  # type: list[bytes]
        layer = message.records[0] if message.records else None  # type: Any
        while isinstance(layer, ICMPv6MLDMultAddrRec):
            records.append(bytes(layer)[:len(bytes(layer)) - len(bytes(layer.payload))])
            layer = layer.payload
        return records, message[Raw].load if Raw in message else b''

    def test_scapy_reads_past_the_records_counted(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        heads = ((), (record(1, SOURCE_1),), (LEADING_OCTETS, record(1, SOURCE_1)))
        cases = [(report(*each) + tail, each, tail) for each in heads for tail, _ in TAILS]
        cases += [(report(*each, count=len(each) + 1) + left, each, left) for each in heads[1:] for left in LEFT]
        for raw, each, tail in cases:
            with self.subTest(records=len(each), tail=tail.hex()), mimic('scapy'), reported() as messages:
                records, data = self.theirs(raw)
                ours = ICMPv6(io.BytesIO(raw), len(raw)).info
                self.assertEqual(messages, [])
                self.assertEqual(ours.data.hex(), tail.hex())
                self.assertEqual(records[:len(each)], list(each))
                if each and len(tail) >= 20:
                    # the departure: Scapy reads a further record from them
                    self.assertGreater(len(records), len(each))
                else:
                    self.assertEqual((len(records), data.hex()), (len(each), tail.hex()))


if __name__ == '__main__':
    unittest.main()
