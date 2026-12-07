# -*- coding: utf-8 -*-
"""An MLDv2 Report record whose Number of Sources runs past the message is no cut (GitHub issue #3433).

RFC 9777 section 5.2.8 has a multicast address record's Number of Sources count the Source
Addresses that follow, so a count past a message that ends there breaks the layout rather
than marking a capture cut. Unset, such a record behind IPv6 reads the whole sources the
message holds, no Auxiliary Data, and the octets of a source the message ends inside as
the Report's ``data``; it warns once through ``nonconforming``, rebuilds byte-exactly, and is
refused on a fresh construction (#3234), as #3418 has the Query. The first source the data
does not hold tells the two apart: one past the message's length breaks the layout, and one
inside it is the capture's cut, which stays a short read. On its own the end of the data is
a cut (#2880), so there it stays one. ``dpkt`` is as unset, as DPKT 1.9.8 reads no MLD
message. ``wireshark`` refuses where ``dissect_mldrv2`` (``epan/dissectors/packet-icmpv6.c``)
throws at a source past the message, "Malformed Packet", and reads as unset where the
capture ends first, "Packet size limited during capture", as tshark 5.0.0 ends each case
here. ``scapy`` reads and builds it silently, as ``test_icmpv6_scapy_report_sources_3414_unit.py``
checks. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import importlib.util
import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_count_past_message_3418_unit import mimic
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import (LEADING, LEADING_OCTETS, record,
                                                                                  report)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

#: Whether DPKT is installed, for :meth:`ReportCountPastTheMessageTests.test_the_installed_dpkt_reads_no_mld_message`.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: The values that follow the RFC here.
UNSET = (None, 'dpkt')

#: Records' Number of Sources, and the octets the message holds past their Multicast Address:
#: the issue's two whole sources of five first.
PAST = (
    (5, SOURCE_1 + SOURCE_2),
    (2, SOURCE_1),
    (2, SOURCE_1 + SOURCE_2[:8]),
    (2, SOURCE_1 + SOURCE_2[:15]),
    (1, SOURCE_1[:8]),
    (2, b''),
    (3, SOURCE_1 + SOURCE_2 + b'abcd'),
)

#: The fields of a record ahead of its sources, as :data:`LEADING` is.
LEADING_FIELDS = {'record_type': 4, 'multicast_address': 'ff02::1:3', 'sources': [SOURCE_2], 'aux_data': b'AUX!'}

#: A record's Number of Sources, the sources its message declares, the octets of them captured
#: (a negative count cuts the 20 octets ahead of them), and whether tshark 5.0.0 ends the frame
#: "Malformed Packet", the first source not captured running past the message.
CUTS = (
    (2, SOURCE_1, -20, False), (2, SOURCE_1, -17, False), (2, SOURCE_1, -10, False), (2, SOURCE_1, -1, False),
    (2, SOURCE_1, 8, False), (2, SOURCE_1, 16, True), (2, SOURCE_1 + SOURCE_2[:8], 20, True),
    (2, SOURCE_1 + SOURCE_2, 20, False), (3, SOURCE_1 + SOURCE_2, 24, False), (3, SOURCE_1 + SOURCE_2, 32, True),
    (2, SOURCE_1[:8], 4, True), (5, SOURCE_1 + SOURCE_2, 0, False), (5, SOURCE_1 + SOURCE_2, 31, False),
)


def past(count: int, length: int) -> str:
    """What a count of ``count`` past a message of ``length`` octets is warned of or refused."""
    return f'ICMPv6: [TypeNo 143] invalid num_sources: {count} source(s) run past the {length} octet(s) of the message'


def built(count: int, length: int) -> str:
    """What a fresh construction counting ``count`` past ``length`` octets built is refused."""
    return f'ICMPv6: [TypeNo 143] invalid num_sources: {count} source(s) run past the {length} octet(s) built'


def once(count: int, length: int) -> 'list[str]':
    """:func:`past` warned of once, on the ``pcapkit`` logger and then through :mod:`warnings`."""
    return [f'logged: {past(count, length)}', f'warned: {past(count, length)}']


def whole(sources: bytes, count: int) -> 'tuple[ipaddress.IPv6Address, ...]':
    """The whole addresses of ``sources``, up to ``count``."""
    return tuple(ipaddress.IPv6Address(sources[16 * index:16 * index + 16])
                 for index in range(min(count, len(sources) // 16)))


class ReportCountPastTheMessageTests(unittest.TestCase):
    """A record's count past the message under each value, and the capture cut it is told from."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def read(self, raw: bytes, *, framed: bool, declared: 'Optional[int]' = None) -> 'tuple[Any, list[str]]':
        """``raw`` read as ICMPv6, on its own or behind IPv6 declaring ``declared`` octets, and its reports."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with reported() as messages:
            if framed:
                frame = mld_ipv6(raw, len(raw) if declared is None else declared)
                layer = IPv6(io.BytesIO(frame), len(frame)).payload
            else:
                layer = ICMPv6(io.BytesIO(raw), len(raw))
        self.assertIsInstance(layer, ICMPv6)
        return layer, messages

    def rebuilds(self, layer: 'Any', raw: bytes, expected: 'list[str]') -> None:
        """``layer`` rebuilds as ``raw`` from its data and from :obj:`dict`, reporting ``expected``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = ICMPv6.from_data(data)
            self.assertEqual(bytes(again).hex(), raw.hex())
            self.assertEqual(messages, expected)
        with reported():
            self.assertEqual(ICMPv6.from_data(layer.info).info, layer.info)

    def test_a_parse_warns_once_and_reads_the_sources_the_message_holds(self) -> None:
        for value in UNSET:
            for count, sources in PAST:
                for aux in (0, 1):
                    for leading in (b'', LEADING):
                        raw = report(*filter(None, (leading, record(count, sources, aux))))
                        with self.subTest(mimic=value, count=count, sources=sources.hex(), aux=aux,
                                          leading=bool(leading)), mimic(value):
                            layer, messages = self.read(raw, framed=True)
                            # one warning, and none that the packet length runs negative
                            self.assertEqual(messages, once(count, len(raw)))
                            info = layer.info
                            self.assertIsNone(info.get('__short_read__'))
                            self.assertEqual((info.num_records, len(info.records)), (1 + bool(leading),) * 2)
                            short = info.records[-1]
                            # RFC 9777 section 5.2.8: the count as on the wire, past the sources held, and
                            # section 5.2.11: no Auxiliary Data, which follows the sources counted
                            self.assertEqual((short.num_sources, short.aux_data_len, short.aux_data), (count, aux, b''))
                            self.assertEqual(short.sources, whole(sources, count))
                            self.assertEqual(info.data.hex(), sources[16 * len(short.sources):].hex())
                            if leading:
                                self.assertEqual((info.records[0].sources, info.records[0].aux_data),
                                                 ((ipaddress.IPv6Address(SOURCE_2),), b'AUX!'))
                            self.rebuilds(layer, raw, messages)

    def test_a_count_of_records_past_the_message_keeps_it(self) -> None:
        # the second record the Report counts lies inside the sources the first counts
        raw = report(record(5, SOURCE_1 + SOURCE_2[:8]), count=2)
        for value in UNSET:
            with self.subTest(mimic=value), mimic(value):
                layer, messages = self.read(raw, framed=True)
                self.assertEqual(messages, once(5, len(raw)))
                self.assertEqual((layer.info.num_records, len(layer.info.records)), (2, 1))
                self.assertEqual(layer.info.data.hex(), SOURCE_2[:8].hex())
                self.rebuilds(layer, raw, messages)

    def test_on_its_own_the_end_of_the_data_is_a_cut(self) -> None:
        for value in UNSET:
            for count, sources in PAST:
                raw = report(record(count, sources))
                with self.subTest(mimic=value, count=count, sources=sources.hex()), mimic(value):
                    layer, messages = self.read(raw, framed=False)
                    self.assertFalse([message for message in messages if 'invalid num_sources' in message])
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    self.assertEqual(len(layer.info.records[0].sources), min(count, -(-len(sources) // 16)))
                    with reported():
                        self.assertEqual(bytes(type(layer).from_data(layer.info)).hex(), raw.hex())

    def test_behind_ipv6_the_frame_rebuilds(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        raw = report(LEADING, record(5, SOURCE_1 + SOURCE_2, 1))
        frame = mld_ipv6(raw, len(raw))
        for value in UNSET:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    packet = IPv6(io.BytesIO(frame), len(frame))
                with reported() as rebuilt:
                    again = IPv6.from_data(packet.info)
                self.assertEqual(str(packet.protochain), 'IPv6:ICMPv6')
                self.assertEqual(bytes(again).hex(), frame.hex())
                self.assertEqual(parsed, once(5, 100))
                self.assertEqual(set(rebuilt), set(parsed))

    def test_a_fresh_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import MulticastAddressRecord
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        short = {'multicast_address': 'ff02::1:3', 'num_sources': 3, 'sources': [SOURCE_1]}
        # the bodies built, the octets from the short record's first source to the message's end,
        # and the count of it: the record last, ahead of the data, ahead of a record, and as data
        record_data = MulticastAddressRecord(record_type=1, aux_data_len=0, num_sources=3,
                                             multicast_address=ipaddress.IPv6Address('ff02::1:3'),
                                             sources=(ipaddress.IPv6Address(SOURCE_1),), aux_data=b'')
        for body, octets, count in (
                ({'records': [short]}, 16, 3),
                ({'records': [LEADING_FIELDS, short]}, 16, 3),
                ({'records': [short], 'data': b'abcd'}, 20, 3),
                ({'records': [dict(short, num_sources=5), LEADING_FIELDS]}, 56, 5),
                ({'records': [record_data]}, 16, 3),
        ):
            for value in (*UNSET, 'wireshark'):
                with self.subTest(mimic=value, body=body), mimic(value), reported():
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built(count, octets))}$'):
                        ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=dict(body, flags=0x8000))
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built(count, octets))}$'):
                        object.__new__(ICMPv6).make(type=143, checksum=b'\xab\xcd', body=dict(body, flags=0x8000))
        # parsed data given to a construction holds to the rule too
        raw = report(LEADING, record(3, SOURCE_1 + SOURCE_2[:8]))
        with mimic(None):
            info = self.read(raw, framed=True)[0].info
        for value in (*UNSET, 'wireshark'):
            with self.subTest(mimic=value, given='data'), mimic(value), reported():
                with self.assertRaisesRegex(ProtocolError, re.escape(past(3, len(raw)))):
                    ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=info)
        with mimic('scapy'), reported() as messages:
            made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                      body={'flags': 0x8000, 'records': [LEADING_FIELDS, short], 'data': SOURCE_2[:8]})
        # as Scapy 2.8.0 counts the Aux Data Len, in octets (#3435)
        raw = report(LEADING_OCTETS, record(3, SOURCE_1 + SOURCE_2[:8]))
        self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))

    def test_a_count_the_octets_after_it_hold_is_built(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # sixteen octets of data hold the second source the count names
        raw = report(record(2, SOURCE_1 + SOURCE_2))
        short = {'multicast_address': 'ff02::1:3', 'num_sources': 2, 'sources': [SOURCE_1]}
        for value in (*UNSET, 'wireshark', 'scapy'):
            # its Auxiliary Data and the data hold it, and are written as given, the Aux Data Len in
            # octets under Scapy (#3435); the data holds the word it counts too (#3444)
            held = report(record(2, SOURCE_1 + b'AUX!' + SOURCE_2[:12] + b'tail', 4 if value == 'scapy' else 1))
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd',
                                          body={'flags': 0x8000, 'records': [short], 'data': SOURCE_2})
                self.assertEqual(bytes(made).hex(), raw.hex())
                layer = ICMPv6(io.BytesIO(bytes(made)), len(raw))
                self.assertEqual((len(layer.info.records[0].sources), layer.info.data), (2, b''))
                made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body={
                    'flags': 0x8000, 'records': [dict(short, aux_data=b'AUX!')], 'data': SOURCE_2[:12] + b'tail'})
                self.assertEqual(bytes(made).hex(), held.hex())
                self.assertEqual((made.info.records[0].aux_data, made.info.data), (b'AUX!', SOURCE_2[:12] + b'tail'))
            self.assertEqual(messages, [])

    def test_a_capture_cut_stays_a_short_read(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for count, sources, captured, overrun in CUTS:
            for leading in (b'', LEADING):
                message = report(*filter(None, (leading, record(count, sources))))
                part = message[:8 + len(leading) + 20 + captured]
                for value in UNSET:
                    with self.subTest(count=count, sources=len(sources), captured=captured, leading=bool(leading),
                                      mimic=value), mimic(value):
                        layer, messages = self.read(part, framed=True, declared=len(message))
                        if part == message:
                            self.assertEqual(messages, once(count, len(message)) if overrun else [])
                            self.assertIsNone(layer.info.get('__short_read__'))
                            self.rebuilds(layer, part, messages)
                            continue
                        # the capture ends inside the message, its count past it or not
                        self.assertFalse([message for message in messages if 'invalid num_sources' in message])
                        self.assertIsNotNone(layer.info.get('__short_read__'))
                        with reported() as rebuilt:
                            again = ICMPv6.from_data(layer.info)
                        self.assertEqual((bytes(again).hex(), rebuilt), (part.hex(), []))
                        self.assertEqual(again.info, layer.info)

    def test_wireshark_refuses_a_count_past_the_message(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for count, sources in PAST:
            for leading in (b'', LEADING):
                raw = report(*filter(None, (leading, record(count, sources))))
                with self.subTest(count=count, sources=sources.hex(), leading=bool(leading)), mimic('wireshark'):
                    with reported(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(past(count, len(raw)))}$'):
                        ICMPv6(io.BytesIO(raw), len(raw))
                    # behind IPv6, a handled refusal: the octets kept, quietly
                    frame = mld_ipv6(raw, len(raw))
                    with reported() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                    self.assertEqual(messages, [])
                    self.assertNotIsInstance(layer, ICMPv6)
                    self.assertEqual(bytes(layer).hex(), raw.hex())

    def test_wireshark_ends_where_the_first_source_not_held_does(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for count, sources, captured, malformed in CUTS:
            for leading in (b'', LEADING):
                message = report(*filter(None, (leading, record(count, sources))))
                part = message[:8 + len(leading) + 20 + captured]
                with self.subTest(count=count, sources=len(sources), captured=captured, leading=bool(leading)):
                    with mimic(None):
                        unset, _ = self.read(part, framed=True, declared=len(message))
                    with mimic('wireshark'):
                        frame = mld_ipv6(part, len(message))
                        with reported() as parsed:
                            packet = IPv6(io.BytesIO(frame), len(frame))
                        layer = packet.payload
                        self.assertEqual(isinstance(layer, ICMPv6), not malformed)
                        if not malformed:
                            self.assertEqual(layer.info, unset.info)
                            with reported() as rebuilt:
                                again = ICMPv6.from_data(layer.info)
                            self.assertEqual((bytes(again).hex(), rebuilt), (part.hex(), []))
                            # and inside the frame rebuilt, which reads the payload made (#3433)
                            with reported() as rebuilt:
                                again = IPv6.from_data(packet.info)
                            self.assertEqual((bytes(again).hex(), set(rebuilt)), (frame.hex(), set(parsed)))

    def test_a_cut_rebuilds_behind_ipv6_under_every_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # the cut shapes, and a Report the IPv6 payload length declares past its count, cut at 52
        shapes = [(report(*filter(None, (leading, record(count, sources)))), 8 + len(leading) + 20 + captured, 0)
                  for count, sources, captured, _ in CUTS for leading in (b'', LEADING)]
        shapes += [(report(record(3, SOURCE_1 + SOURCE_2)), 52, pad) for pad in (0, 2)]
        for message, captured, pad in shapes:
            declared = len(message) + pad
            frame = mld_ipv6(message + bytes(pad), declared)[:40 + captured]
            for value in (*UNSET, 'wireshark', 'scapy'):
                with self.subTest(message=message.hex(), declared=declared, captured=captured, mimic=value), \
                        mimic(value):
                    with reported() as parsed:
                        packet = IPv6(io.BytesIO(frame), len(frame))
                    if not isinstance(packet.payload, ICMPv6):
                        continue
                    with reported() as rebuilt:
                        again = IPv6.from_data(packet.info)
                    self.assertEqual((bytes(again).hex(), set(rebuilt)), (frame.hex(), set(parsed)))
                    with reported():
                        self.assertEqual(again.info, packet.info)

    def test_a_record_built_without_auxiliary_data_has_zeros_for_its_words(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # the data holds the second source counted, past the Auxiliary Data
        short = {'multicast_address': 'ff02::1:3', 'aux_data_len': 1, 'num_sources': 2, 'sources': [SOURCE_1]}
        zeros = report(record(2, SOURCE_1 + bytes(4) + SOURCE_2, 1))
        aux = report(record(2, SOURCE_1 + b'AUX!' + SOURCE_2, 1))
        none = report(record(2, SOURCE_1 + SOURCE_2, 1))
        for value in (*UNSET, 'wireshark', 'scapy'):
            # an ``aux_data`` given is written as given, and Scapy builds none where none is given (#3435)
            for given, raw in (({}, none if value == 'scapy' else zeros), ({'aux_data': b'AUX!'}, aux),
                               ({'aux_data': b''}, none)):
                body = {'flags': 0x8000, 'records': [dict(short, **given)], 'data': SOURCE_2}
                if raw is none and value != 'scapy':
                    # the word counted is then past the message, as its Auxiliary Data (#3444)
                    with self.subTest(mimic=value, given=given), mimic(value), reported(), \
                            self.assertRaisesRegex(ProtocolError, 'invalid aux_data_len: 1 word'):
                        ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                    continue
                with self.subTest(mimic=value, given=given), mimic(value), reported() as messages:
                    made = ICMPv6.from_fields(type=143, checksum=b'\xab\xcd', body=body)
                    self.assertEqual(bytes(made).hex(), raw.hex())
                    self.assertEqual(bytes(ICMPv6.from_data(made.info)).hex(), raw.hex())
                self.assertEqual(messages, [])

    def test_wireshark_refuses_a_cut_on_its_own_inside_a_record(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # on its own the data is the message, so a cut inside a record leaves a field past it, which
        # the warning names, its 20 fixed octets and its Auxiliary Data by their counts (#3444)
        raw = report(LEADING, record(2, SOURCE_1 + SOURCE_2))
        fields = {'num_records': (range(9, 28), range(49, 68)), 'num_sources': (range(28, 44), range(68, 100)),
                  'aux_data_len': (range(44, 48),)}
        for cut in range(4, len(raw)):
            part = raw[:cut]
            field = next((name for name, spans in fields.items() if any(cut in span for span in spans)), None)
            with self.subTest(cut=cut), mimic('wireshark'), reported():
                if field is not None:
                    with self.assertRaisesRegex(ProtocolError, f'invalid {field}'):
                        ICMPv6(io.BytesIO(part), cut)
                else:
                    self.assertIsNotNone(ICMPv6(io.BytesIO(part), cut).info.get('__short_read__'))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_reads_no_mld_message(self) -> None:
        from dpkt.icmp6 import ICMP6

        # DPKT 1.9.8: ``ICMP6._typesw`` holds no type 143, so ``unpack`` keeps the body as octets
        raw = report(record(5, SOURCE_1 + SOURCE_2))
        self.assertEqual(ICMP6(raw).data, raw[4:])


if __name__ == '__main__':
    unittest.main()
