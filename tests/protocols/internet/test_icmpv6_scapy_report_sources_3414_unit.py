# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an MLDv2 Report record's short source list reads as Scapy 2.8.0 does.

GitHub issue #3414, after #3407. Scapy 2.8.0's ``IP6ListField.getfield`` in
``scapy/layers/inet6.py`` reads ``ICMPv6MLDMultAddrRec``'s ``sources``, ``16 * sources_number``
octets long, as whole addresses, and leaves the octets of one the message ends inside to the
next layer, a ``Raw`` past the record (secdev/scapy#5149). Under ``scapy``, a record (RFC 9777
section 5.2) whose Number of Sources runs past the message reads the whole addresses it holds,
and the Report's Additional Data the octets past them, as ``mldv2_record_source_length`` and
``MLDv2Report.post_process`` have it; it reads and builds silently, and rebuilds byte-exactly.
One the capture cuts inside its source list reads the octets captured so too (#3436), and one
it cuts ahead of the list reads as unset.

Unset and ``dpkt`` read the list on its own as a cut, the source the message ends inside
zero-filled, and warn of it inside a frame, where ``wireshark`` refuses it (#3433). Where Scapy
is installed, it reads each case as the mimic does, on the release CI pins alone (#3404). Every
octet string is built here.

"""
from __future__ import annotations

import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import GROUP, SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, ReadTestCase, mimic

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one process variable's switch at one site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The values other than ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: The values that read a short source list on its own as a cut.
CUT = (None, 'dpkt')

#: A record's Number of Sources, and the octets the message holds past its Multicast Address.
SHORT = (
    (2, SOURCE_1 + SOURCE_2[:8]),
    (2, SOURCE_1 + SOURCE_2[:15]),
    (2, SOURCE_1 + SOURCE_2[:1]),
    (2, SOURCE_1),
    (1, SOURCE_1[:8]),
    (2, b''),
    (3, SOURCE_1 + SOURCE_2 + b'abcd'),
)

#: A whole record ahead of the short one: CHANGE_TO_EXCLUDE_MODE, a source and a word of
#: auxiliary data.
LEADING = bytes.fromhex('04' '01' '0001') + GROUP + SOURCE_2 + b'AUX!'

#: :data:`LEADING` as Scapy 2.8.0 counts its Aux Data Len, in octets (#3435).
LEADING_OCTETS = bytes.fromhex('04' '04' '0001') + GROUP + SOURCE_2 + b'AUX!'


def record(count: int, sources: bytes, aux_len: int = 0) -> bytes:
    """A MODE_IS_INCLUDE record (RFC 9777 section 5.2) of group ff02::1:3, counting ``count``, then ``sources``."""
    return bytes([1, aux_len]) + count.to_bytes(2, 'big') + GROUP + sources


def report(*records: bytes, count: 'int | None' = None) -> bytes:
    """An MLDv2 Report (RFC 9777 section 5.2) of Flags 0x8000, its Number of Records ``count``, then ``records``."""
    number = len(records) if count is None else count
    return bytes.fromhex('8f00' 'abcd' '8000') + number.to_bytes(2, 'big') + b''.join(records)


def leading(value: 'Optional[str]') -> bytes:
    """:data:`LEADING`, as ``value`` counts its Aux Data Len."""
    return LEADING_OCTETS if value == 'scapy' else LEADING


def without(info: 'Any', name: str) -> 'dict[str, Any]':
    """The fields of ``info`` but ``name``."""
    return {key: value for key, value in info.items() if key != name}


def addresses(sources: bytes, count: int) -> 'tuple[ipaddress.IPv6Address, ...]':
    """The whole addresses of ``sources``, up to ``count``."""
    return tuple(ipaddress.IPv6Address(sources[16 * index:16 * index + 16])
                 for index in range(min(count, len(sources) // 16)))


class ReportTests(ReadTestCase):
    """An MLDv2 Report record whose Number of Sources runs past the message, under each value."""

    def test_scapy_reads_the_whole_addresses_the_message_holds(self) -> None:
        for count, sources in SHORT:
            whole = min(count, len(sources) // 16)
            for head in (b'', LEADING_OCTETS):
                raw = report(*filter(None, (head, record(count, sources))))
                for framed in (False, True):
                    with self.subTest(count=count, sources=sources.hex(), leading=bool(head), framed=framed), \
                            mimic('scapy'):
                        layer, messages = self.read(raw, framed=framed)
                        self.assertEqual(messages, [])
                        info = layer.info
                        self.assertIsNone(info.get('__short_read__'))
                        self.assertEqual(info.num_records, 1 + bool(head))
                        short = info.records[-1]
                        # RFC 9777 section 5.2.8: the Number of Sources as on the wire
                        self.assertEqual((short.num_sources, short.aux_data), (count, b''))
                        self.assertEqual(short.sources, addresses(sources, count))
                        self.assertEqual(info.data.hex(), sources[16 * whole:].hex())
                        if head:
                            self.assertEqual((info.records[0].sources, info.records[0].aux_data),
                                             ((ipaddress.IPv6Address(SOURCE_2),), b'AUX!'))
                        self.rebuilds(layer, raw)

    def test_scapy_reads_it_under_a_number_of_records_past_the_message(self) -> None:
        raw = report(record(2, SOURCE_1 + SOURCE_2[:8]), count=2)
        with mimic('scapy'):
            layer, messages = self.read(raw, framed=True)
        self.assertEqual(messages, [])
        self.assertEqual((layer.info.num_records, len(layer.info.records)), (2, 1))
        self.assertEqual(layer.info.records[0].sources, (ipaddress.IPv6Address(SOURCE_1),))
        self.assertEqual(layer.info.data.hex(), SOURCE_2[:8].hex())
        with mimic('scapy'):
            self.rebuilds(layer, raw)

    def test_scapy_reads_an_auxiliary_data_from_the_octets_left(self) -> None:
        # Scapy 2.8.0 counts the Aux Data Len in octets (#3435)
        raw = report(record(2, SOURCE_1 + SOURCE_2[:8], aux_len=1))
        for framed in (False, True):
            with self.subTest(framed=framed), mimic('scapy'):
                layer, messages = self.read(raw, framed=framed)
                self.assertEqual(messages, [])
                self.assertEqual(layer.info.records[0].aux_data.hex(), SOURCE_2[:1].hex())
                self.assertEqual(layer.info.data.hex(), SOURCE_2[1:8].hex())
                self.rebuilds(layer, raw)

    def test_unset_and_dpkt_read_one_on_its_own_as_a_cut(self) -> None:
        for count, sources in SHORT:
            raw = report(record(count, sources))
            for value in CUT:
                with self.subTest(count=count, sources=sources.hex(), mimic=value), mimic(value):
                    layer, messages = self.read(raw)
                    self.assertEqual(messages, [])
                    info = layer.info
                    self.assertEqual(info.get('__short_read__') is not None, len(sources) < 16 * count)
                    self.assertEqual(len(info.records[0].sources), min(count, -(-len(sources) // 16)))
                    self.assertEqual(info.data, b'')
                    self.rebuilds(layer, raw)

    def test_scapy_keeps_a_capture_cut_ahead_of_a_source_list(self) -> None:
        # one inside a source list reads the octets captured (#3436)
        whole = report(LEADING, record(2, SOURCE_1 + SOURCE_2))
        for cut in (12, 20, 52, 60, 67):
            with mimic(None):
                unset, _ = self.read(whole[:cut], framed=True, declared=len(whole))
            # the same record, its Aux Data Len counting the same octets as Scapy 2.8.0 does (#3435)
            part = report(LEADING_OCTETS, record(2, SOURCE_1 + SOURCE_2))[:cut]
            with self.subTest(cut=cut), mimic('scapy'):
                layer, _ = self.read(part, framed=True, declared=len(whole))
                info = layer.info
                self.assertIsNotNone(info.get('__short_read__'))
                self.assertEqual((info.get('__short_read__'), without(info, 'records')),
                                 (unset.info.get('__short_read__'), without(unset.info, 'records')))
                self.assertEqual(info.records[1:], unset.info.records[1:])
                self.assertEqual(without(info.records[0], 'aux_data_len'),
                                 without(unset.info.records[0], 'aux_data_len'))
                self.assertEqual((info.records[0].aux_data_len, unset.info.records[0].aux_data_len), (4, 1))
                self.rebuilds(layer, part)

    def test_scapy_makes_then_parses(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        raw = report(LEADING_OCTETS, record(3, SOURCE_1 + SOURCE_2 + b'abcd'))
        with mimic('scapy'), reported() as messages:
            made = bytes(object.__new__(ICMPv6).make(type=143, checksum=b'\xab\xcd', body={
                'flags': 0x8000, 'data': b'abcd', 'records': [
                    {'record_type': 4, 'multicast_address': 'ff02::1:3', 'sources': [SOURCE_2], 'aux_data': b'AUX!'},
                    {'multicast_address': 'ff02::1:3', 'num_sources': 3, 'sources': [SOURCE_1, SOURCE_2]},
                ],
            }))
            self.assertEqual(made.hex(), raw.hex())
            layer, _ = self.read(made)
            short = layer.info.records[-1]
            self.assertEqual((short.num_sources, len(short.sources), layer.info.data), (3, 2, b'abcd'))
        self.assertEqual(messages, [])

    def test_a_whole_list_is_the_control(self) -> None:
        for value in (*OTHERS, 'scapy'):
            raw = report(leading(value), record(2, SOURCE_1 + SOURCE_2))
            for framed in (False, True):
                with self.subTest(mimic=value, framed=framed), mimic(value):
                    layer, messages = self.read(raw, framed=framed)
                    self.assertEqual((messages, layer.info.data), ([], b''))
                    self.assertEqual([len(each.sources) for each in layer.info.records], [1, 2])
                    self.rebuilds(layer, raw)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def theirs(self, raw: bytes) -> 'tuple[list[tuple[int, list[str]]], bytes]':
        """Scapy's records, as Number of Sources and sources, and the octets it leaves as ``Raw``."""
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLReport2, IPv6
        from scapy.packet import Raw

        message = IPv6(mld_ipv6(raw, len(raw))).payload
        self.assertIsInstance(message, ICMPv6MLReport2)
        # each record carries the next as its payload, as its ``default_payload_class`` has it
        records = []  # type: list[tuple[int, list[str]]]
        layer = message.records[0] if message.records else None  # type: Any
        while isinstance(layer, ICMPv6MLDMultAddrRec):
            records.append((layer.sources_number, layer.sources))
            layer = layer.payload
        return records, message[Raw].load if Raw in message else b''

    def test_mldv2_report(self) -> None:
        cases = [(count, sources) for count, sources in SHORT]
        cases += [(2, SOURCE_1 + SOURCE_2[:cut]) for cut in range(16)] + [(2, SOURCE_1 + SOURCE_2)]
        for count, sources in cases:
            for head in (b'', LEADING_OCTETS):
                raw = report(*filter(None, (head, record(count, sources))))
                with self.subTest(count=count, sources=sources.hex(), leading=bool(head)), mimic('scapy'):
                    records, data = self.theirs(raw)
                    ours, _ = self.read(raw, framed=True)
                    self.assertEqual(records, [(each.num_sources, [str(source) for source in each.sources])
                                               for each in ours.info.records])
                    self.assertEqual(data.hex(), ours.info.data.hex())


if __name__ == '__main__':
    unittest.main()
