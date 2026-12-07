# -*- coding: utf-8 -*-
"""An MLDv2 Report record whose fixed fields or Auxiliary Data run past the message is no cut (GitHub issue #3444).

RFC 9777 section 5.2 has Number of Records count the records that follow, each with 20 octets
ahead of its sources, and section 5.2.7 has Aux Data Len count the 32-bit words of Auxiliary
Data after them, so a message that ends inside either, or before a record counted, breaks the
layout rather than marking a capture cut, as #3433 has a record's Number of Sources. Unset,
such a Report behind IPv6 keeps the octets of a record whose 20 octets the message ends inside
as its ``data`` (#3434), and the Auxiliary Data the message holds as that record's
``aux_data``, as #3458 has an IGMPv3 group record; it warns once through ``nonconforming``,
naming Number of Records or Aux Data Len, rebuilds byte-exactly, and is refused on a fresh
construction. A Report the capture cuts, or one parsed on its own, whose end of the data is a
cut (#2880), stays a short read. ``dpkt`` is as unset, as DPKT 1.9.8 reads no MLD message.
``wireshark`` refuses where ``dissect_mldrv2`` (``epan/dissectors/packet-icmpv6.c``) throws at
a field past the message, "Malformed Packet", and reads silently a count of records from the
message's end on, which it does not read, as tshark 5.0.0 ends each case here. ``scapy`` reads
and builds it silently, as Scapy 2.8.0 does, which ``TheInstalledScapyTests`` checks. Every
case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_report_count_past_message_3433_unit import LEADING_FIELDS
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import (LEADING, LEADING_OCTETS, leading,
                                                                                  record, report)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

#: The values that follow the RFC here.
UNSET = (None, 'dpkt')

#: A whole record of one source, as :data:`SOURCE_FIELDS` builds it.
ONE_SOURCE = record(1, SOURCE_1)

#: The fields of :data:`ONE_SOURCE`.
SOURCE_FIELDS = {'multicast_address': 'ff02::1:3', 'sources': [SOURCE_1]}

#: The records ahead of the one the message ends inside or before: none, one and two.
HEADS = ((), (LEADING,), (LEADING, ONE_SOURCE))

#: The octets a message holds of a record counted past those it holds whole: none, or fewer than
#: the 20 ahead of its sources (RFC 9777 section 5.2).
LEFT = (b'', record(0, b'')[:1], record(0, b'')[:4], record(0, b'')[:10], record(0, b'')[:19])

#: A record whose Auxiliary Data runs past the message: its sources, its Aux Data Len, and the
#: octets of that data the message holds.
AUX = ((b'', 2, b'AUXD'), (b'', 2, b''), (SOURCE_1, 1, b'AUX'), (SOURCE_1, 3, b'AUXDAUXD123'), (b'', 255, bytes(100)))


def counted(heads: 'tuple[bytes, ...]', left: bytes, extra: int = 1) -> bytes:
    """A Report of ``heads``, then ``left``, counting ``extra`` records past ``heads``."""
    return report(*heads, left, count=len(heads) + extra)


def aux_past(heads: 'tuple[bytes, ...]', sources: bytes, words: int, held: bytes, extra: int = 0) -> bytes:
    """A Report of ``heads``, then a record of ``sources`` counting ``words`` of Auxiliary Data, ``held`` of it."""
    return report(*heads, record(len(sources) // 16, sources + held, words), count=len(heads) + 1 + extra)


def records_past(count: int, length: int) -> str:
    """What a count of ``count`` records past a message of ``length`` octets is warned of or refused."""
    return f'ICMPv6: [TypeNo 143] invalid num_records: {count} record(s) run past the {length} octet(s) of the message'


def words_past(words: int, length: int) -> str:
    """What ``words`` of Auxiliary Data past a message of ``length`` octets are warned of or refused."""
    return (f'ICMPv6: [TypeNo 143] invalid aux_data_len: {words} word(s) of Auxiliary Data run past the '
            f'{length} octet(s) of the message')


def once(message: str) -> 'list[str]':
    """``message`` warned of once, on the ``pcapkit`` logger and then through :mod:`warnings`."""
    return [f'logged: {message}', f'warned: {message}']


#: Reports the capture cuts, and the fewest octets captured at which tshark 5.0.0 ends the frame
#: "Malformed Packet", the first field not captured running past the message, or :data:`None`.
CUTS = (
    (counted((LEADING,), record(0, b'')[:10]), 52),     # the Multicast Address past the message
    (aux_past((), SOURCE_1, 2, b'AUXD'), 44),           # the Auxiliary Data past it
    (counted((LEADING,), b''), None),                   # no record read from the message's end on
    (counted((), record(0, b'')[:19], 2), 12),          # the Multicast Address, with none of the record held
    (counted((), record(0, b'')[:1], 2), 9),            # the Aux Data Len past it
)


class ReportRecordPastTheMessageTests(unittest.TestCase):
    """A record's fixed fields or Auxiliary Data past the message under each value, and the cut it is told from."""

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
            self.assertEqual((bytes(again).hex(), messages), (raw.hex(), expected))
        with reported():
            self.assertEqual(ICMPv6.from_data(layer.info).info, layer.info)
        if packet is not None:
            with reported() as messages:
                again = IPv6.from_data(packet.info)
            self.assertEqual((bytes(again).hex(), set(messages)), (bytes(packet).hex(), set(expected)))

    def test_a_count_past_the_records_present_warns_once(self) -> None:
        for value in UNSET:
            for heads in HEADS:
                for left in LEFT:
                    for extra in (1, 2):
                        raw = counted(heads, left, extra)
                        with self.subTest(mimic=value, records=len(heads), left=left.hex(), extra=extra), \
                                mimic(value):
                            packet, layer, messages = self.read(raw, framed=True)
                            self.assertEqual(messages, once(records_past(len(heads) + extra, len(raw))))
                            info = layer.info
                            self.assertIsNone(info.get('__short_read__'))
                            # RFC 9777 section 5.2: the count as on the wire, past the records held, whose
                            # leftover octets are no record
                            self.assertEqual((info.num_records, len(info.records)), (len(heads) + extra, len(heads)))
                            self.assertEqual(info.data.hex(), left.hex())
                            self.rebuilds(packet, layer, raw, messages)

    def test_auxiliary_data_past_the_message_warns_once_and_keeps_what_it_holds(self) -> None:
        for value in UNSET:
            for heads in HEADS:
                for sources, words, held in AUX:
                    for extra in (0, 1):
                        raw = aux_past(heads, sources, words, held, extra)
                        with self.subTest(mimic=value, records=len(heads), sources=len(sources), words=words,
                                          held=len(held), extra=extra), mimic(value):
                            packet, layer, messages = self.read(raw, framed=True)
                            # one warning, naming the field the message ends inside
                            self.assertEqual(messages, once(words_past(words, len(raw))))
                            info = layer.info
                            self.assertIsNone(info.get('__short_read__'))
                            self.assertEqual((len(info.records), info.data), (len(heads) + 1, b''))
                            # RFC 9777 section 5.2.7: the Aux Data Len as on the wire, and the octets of
                            # its Auxiliary Data the message holds, with no zeros past them
                            last = info.records[-1]
                            self.assertEqual((last.aux_data_len, last.aux_data.hex(), len(last.sources)),
                                             (words, held.hex(), len(sources) // 16))
                            self.rebuilds(packet, layer, raw, messages)

    def test_on_its_own_the_end_of_the_data_is_a_cut(self) -> None:
        shapes = [counted(heads, left) for heads in HEADS for left in LEFT]
        shapes += [aux_past(heads, *each) for heads in HEADS for each in AUX]
        for value in UNSET:
            for raw in shapes:
                with self.subTest(mimic=value, raw=raw.hex()), mimic(value):
                    _, layer, messages = self.read(raw, framed=False)
                    self.assertFalse([message for message in messages if 'invalid' in message])
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    self.rebuilds(None, layer, raw, [])

    def test_a_capture_cut_stays_a_short_read(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for message, _ in CUTS:
            for captured in range(8, len(message)):
                part = message[:captured]
                for value in (*UNSET, 'wireshark', 'scapy'):
                    with self.subTest(message=message.hex(), captured=captured, mimic=value), mimic(value):
                        frame = mld_ipv6(part, len(message))
                        with reported() as parsed:
                            packet = IPv6(io.BytesIO(frame), len(frame))
                        if not isinstance(packet.payload, ICMPv6):
                            continue
                        layer = packet.payload
                        self.assertFalse([each for each in parsed if 'invalid' in each])
                        if value != 'scapy':
                            self.assertIsNotNone(layer.info.get('__short_read__'))
                        with reported() as rebuilt:
                            again = ICMPv6.from_data(layer.info)
                        self.assertEqual((bytes(again).hex(), rebuilt), (part.hex(), []))
                        with reported() as rebuilt:
                            again = IPv6.from_data(packet.info)
                        self.assertEqual((bytes(again).hex(), set(rebuilt)), (frame.hex(), set(parsed)))

    def test_wireshark_refuses_it(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [(counted(heads, left, extra), records_past(len(heads) + extra, len(counted(heads, left, extra))))
                 for heads in HEADS for left in LEFT[1:] for extra in (1, 2)]
        cases += [(raw, words_past(each[1], len(raw))) for heads in HEADS for each in AUX
                  for raw in (aux_past(heads, *each),)]
        for raw, refused in cases:
            with self.subTest(raw=raw.hex()), mimic('wireshark'):
                with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                    ICMPv6(io.BytesIO(raw), len(raw))
                # behind IPv6, a handled refusal: the octets kept, quietly
                frame = mld_ipv6(raw, len(raw))
                with reported() as messages:
                    layer = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual(messages, [])
                self.assertNotIsInstance(layer, ICMPv6)
                self.assertEqual(bytes(layer).hex(), raw.hex())

    def test_wireshark_reads_a_count_from_the_end_of_the_message_on_silently(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # dissect_mldrv2 reads records while octets of the message are left, whatever the count
        for heads in HEADS:
            for extra in (1, 2):
                raw = counted(heads, b'', extra)
                fields = [LEADING_FIELDS, SOURCE_FIELDS][:len(heads)]
                with self.subTest(records=len(heads), extra=extra), mimic('wireshark'):
                    packet, layer, messages = self.read(raw, framed=True)
                    self.assertEqual(messages, [])
                    self.assertEqual((len(layer.info.records), layer.info.data), (len(heads), b''))
                    self.rebuilds(packet, layer, raw, [])
                    with reported() as messages:
                        made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body={
                            'flags': 0x8000, 'num_records': len(heads) + extra, 'records': fields})
                    self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))

    def test_wireshark_ends_where_the_first_field_not_held_does(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for message, malformed in CUTS:
            for captured in range(8, len(message) + 1):
                part = message[:captured]
                refused = malformed is not None and captured >= malformed
                with self.subTest(message=message.hex(), captured=captured):
                    with mimic(None):
                        _, unset, _ = self.read(part, framed=True, declared=len(message))
                    frame = mld_ipv6(part, len(message))
                    with mimic('wireshark'), reported() as parsed:
                        packet = IPv6(io.BytesIO(frame), len(frame))
                    self.assertEqual(isinstance(packet.payload, ICMPv6), not refused)
                    if refused:
                        self.assertEqual(parsed, [])
                        continue
                    # where Wireshark ends the frame "Packet size limited during capture", as unset
                    self.assertEqual(packet.payload.info, unset.info)
                    with mimic('wireshark'), reported() as rebuilt:
                        again = IPv6.from_data(packet.info)
                    self.assertEqual((bytes(again).hex(), set(rebuilt)), (frame.hex(), set(parsed)))

    def test_a_fresh_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for heads in HEADS:
            for left in LEFT:
                for extra in (1, 2):
                    fields = [LEADING_FIELDS, SOURCE_FIELDS][:len(heads)]
                    body = {'flags': 0x8000, 'num_records': len(heads) + extra, 'records': fields, 'data': left}
                    raw = counted(heads, left, extra)
                    built = (f'ICMPv6: [TypeNo 143] invalid num_records: {len(heads) + extra} record(s) run past '
                             f'the {len(raw) - 8} octet(s) built')
                    # Wireshark reads no record from the message's end on
                    for value in (*UNSET, 'wireshark') if left else UNSET:
                        with self.subTest(mimic=value, records=len(heads), left=left.hex(), extra=extra), \
                                mimic(value), reported():
                            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                                ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                                object.__new__(ICMPv6).make(type=143, checksum=b'\xab\xcd', body=body)
                    # Scapy 2.8.0 builds the count given, the Aux Data Len in octets (#3435)
                    with self.subTest(mimic='scapy', records=len(heads), left=left.hex(), extra=extra), \
                            mimic('scapy'), reported() as messages:
                        made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                    scapy = report(*(leading('scapy') if each == LEADING else each for each in heads), left,
                                   count=len(heads) + extra)
                    self.assertEqual((bytes(made).hex(), messages), (scapy.hex(), []))
        # a record the octets after those built hold, whose Auxiliary Data runs past them
        body = {'flags': 0x8000, 'num_records': 2, 'records': [SOURCE_FIELDS], 'data': record(0, b'AUXD', 2)}
        built = 'ICMPv6: [TypeNo 143] invalid aux_data_len: 2 word(s) of Auxiliary Data run past the 4 octet(s) built'
        for value in (*UNSET, 'wireshark'):
            with self.subTest(mimic=value, given='data'), mimic(value), reported():
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                    ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
        # parsed data given to a construction holds to the rule too
        for raw, count in ((counted((LEADING,), b'abc'), 2), (counted((LEADING,), b''), 2)):
            with mimic(None):
                info = self.read(raw, framed=True)[1].info
            for value in (*UNSET, 'wireshark') if raw[48:] else UNSET:
                with self.subTest(mimic=value, given=raw.hex()), mimic(value), reported():
                    with self.assertRaisesRegex(ProtocolError, re.escape(records_past(count, len(raw)))):
                        ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=info)

    def test_a_construction_fills_aux_data_out_and_a_rebuild_writes_it_as_read(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # a construction fills Auxiliary Data out with zeros to its Aux Data Len, given the octets or
        # parsed ones a message ended inside, as IGMPv3's (#3458); its data model holds the zeros, so
        # it rebuilds as made
        raw = aux_past((), b'', 2, b'AUXD')
        with mimic(None):
            info = self.read(raw, framed=True)[1].info
        fields = {'multicast_address': 'ff02::1:3'}
        for given, built in (({**fields, 'aux_data_len': 2}, record(0, bytes(8), 2)),
                             ({**fields, 'aux_data_len': 1, 'aux_data': b'AU'}, record(0, b'AU\x00\x00', 1)),
                             (info.records[0], record(0, b'AUXD' + bytes(4), 2))):
            for value in (*UNSET, 'wireshark'):
                body = {'flags': 0x8000, 'records': [given]}
                with self.subTest(mimic=value, built=built.hex()), mimic(value):
                    with reported() as messages:
                        made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                        again = ICMPv6.from_data(made.info)
                        plain = object.__new__(ICMPv6).make(type=143, checksum=b'\xab\xcd', body=body)
                    self.assertEqual((bytes(made).hex(), bytes(again).hex(), bytes(plain).hex(), messages),
                                     (report(built).hex(), report(built).hex(), report(built).hex(), []))
                    self.assertEqual(made.info.records[0].aux_data.hex(), built[20:].hex())
        # while the rebuild of that parse writes the octets it read; ``wireshark`` refuses the parse
        for value in UNSET:
            with self.subTest(mimic=value, rebuilt=raw.hex()), mimic(value):
                with reported() as messages:
                    again = ICMPv6.from_data(info)
                self.assertEqual((bytes(again).hex(), messages), (raw.hex(), once(words_past(2, len(raw)))))

    def test_a_construction_of_more_aux_data_than_counted_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 9777 section 5.2.7: the Aux Data Len counts the words a record's Auxiliary Data takes,
        # so octets past them would build bytes its data model does not read
        fields = {'multicast_address': 'ff02::1:3'}
        for words, given in ((1, b'AUXDE'), (0, b'AUXD'), (2, b'AUXDAUXD12')):
            body = {'flags': 0x8000, 'records': [{**fields, 'aux_data_len': words, 'aux_data': given}]}
            refused = f'ICMPv6: invalid aux_data: {len(given)} octets for {words} word(s)'
            for value in (*UNSET, 'wireshark'):
                with self.subTest(mimic=value, words=words, given=len(given)), mimic(value), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                        ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                        object.__new__(ICMPv6).make(type=143, checksum=b'\xab\xcd', body=body)
            # Scapy 2.8.0 builds the ``auxdata`` given, whatever its octet count ``auxdata_len`` says (#3435)
            with self.subTest(mimic='scapy', words=words, given=len(given)), mimic('scapy'), \
                    reported() as messages:
                made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
            self.assertEqual((bytes(made).hex(), messages), (report(record(0, given, words)).hex(), []))

    def test_scapy_reads_and_builds_it_silently(self) -> None:
        for heads in HEADS:
            for left in LEFT:
                for extra in (1, 2):
                    raw = counted(tuple(leading('scapy') if each == LEADING else each for each in heads), left, extra)
                    with self.subTest(records=len(heads), left=left.hex(), extra=extra), mimic('scapy'):
                        packet, layer, messages = self.read(raw, framed=True)
                        self.assertEqual(messages, [])
                        self.assertEqual((len(layer.info.records), layer.info.data.hex()), (len(heads), left.hex()))
                        self.rebuilds(packet, layer, raw, [])


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads a count past the records present as the ``scapy`` row has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def theirs(raw: bytes) -> 'tuple[int, bytes]':
        """How many records Scapy reads, and the octets it leaves as ``Raw`` among or past them."""
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLReport2, IPv6
        from scapy.packet import NoPayload, Raw

        message = IPv6(mld_ipv6(raw, len(raw))).payload
        assert isinstance(message, ICMPv6MLReport2)
        count, octets = 0, b''
        for layer in message.records:
            # each record carries the octets past it as its payload, as its ``default_payload_class`` has it
            while not isinstance(layer, NoPayload):
                if isinstance(layer, ICMPv6MLDMultAddrRec):
                    count += 1
                elif isinstance(layer, Raw):
                    octets += layer.load
                layer = layer.payload
        return count, octets

    def test_scapy_reads_a_count_past_the_records_present_silently(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for heads in ((), (LEADING_OCTETS,), (LEADING_OCTETS, ONE_SOURCE)):
            for left in LEFT:
                raw = counted(heads, left)
                with self.subTest(records=len(heads), left=left.hex()), mimic('scapy'), reported() as messages:
                    count, octets = self.theirs(raw)
                    ours = ICMPv6(io.BytesIO(raw), len(raw)).info
                self.assertEqual(messages, [])
                self.assertEqual((count, octets.hex()), (len(heads), left.hex()))
                self.assertEqual((len(ours.records), ours.data.hex()), (count, octets.hex()))


if __name__ == '__main__':
    unittest.main()
