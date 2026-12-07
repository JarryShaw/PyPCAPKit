# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an MLDv2 source list or Auxiliary Data the capture cuts reads as Scapy 2.8.0 does.

GitHub issue #3436, after #3407, #3414 and #3435. Scapy 2.8.0's ``IPv6.extract_padding``
(``scapy/layers/inet6.py``) keeps the octets ``plen`` counts, up to those captured, so a
capture cut reads as the whole message: ``IP6ListField.getfield`` reads ``ICMPv6MLQuery2``'s
and ``ICMPv6MLDMultAddrRec``'s ``sources`` as the whole addresses captured and leaves the rest
to the next field, and ``StrLenField`` reads a record's ``auxdata`` as the octets captured.
Under ``scapy``, a Query (RFC 9777 section 5.1) or a Report record (RFC 9777 section 5.2) the
capture cuts inside its source list or Auxiliary Data reads so, through
``_scapy_octets_left``, the octets past them the Query's or Report's ``data``; it reads
silently and rebuilds byte-exactly. A cut ahead of the list (#3471), and every other value, keep
the built-in short read. Where Scapy is installed, it reads each case as the mimic does, on the
release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, ReadTestCase, mimic, query
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import (LEADING, LEADING_OCTETS, addresses,
                                                                                 record, report)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one process variable's switch at three sites, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The values other than ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: Queries, as Number of Sources and the octets the message holds past it: a whole list,
#: one with data past it, and a count past the message.
QUERIES = ((2, SOURCE_1 + SOURCE_2), (2, SOURCE_1 + SOURCE_2 + b'XYZ'), (3, SOURCE_1 + SOURCE_2 + b'abcd'))

#: The two-record Report of the issue, its Aux Data Len counting octets as Scapy 2.8.0 does
#: (#3435): records at octets 8 and 48, their sources from 28 and 68.
WHOLE = report(LEADING_OCTETS, record(2, SOURCE_1 + SOURCE_2))

#: :data:`WHOLE` as the other values count its Aux Data Len, in 32-bit words.
WORDS = report(LEADING, record(2, SOURCE_1 + SOURCE_2))

#: The cuts of :data:`WHOLE` inside a record's sources or Auxiliary Data.
LISTED = (*range(28, 48), *range(68, 100))

#: The cuts of :data:`WHOLE` inside a record's 20 octets ahead of its sources.
AHEAD = (*range(9, 28), *range(49, 68))

#: The cuts of :data:`WHOLE` at the end of the first record's 20 octets and at the end of that
#: record, with its sources and Auxiliary Data as Scapy 2.8.0 reads them.
BOUNDARIES = ((28, (), b''), (48, addresses(SOURCE_2, 1), b'AUX!'))

#: Four octets of Auxiliary Data.
AUX = b'AUXD'


def held(octets: bytes, count: int) -> int:
    """The whole addresses ``octets`` holds, up to ``count``."""
    return min(count, len(octets) // 16)


class CaptureCutTestCase(ReadTestCase):
    """Helpers: read a capture cut behind IPv6, and check its frame's rebuild."""

    def cut(self, raw: bytes, declared: int) -> 'Any':
        """``raw`` read behind IPv6 declaring ``declared`` octets, reporting nothing, rebuilt byte-exactly."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        layer, messages = self.read(raw, framed=True, declared=declared)
        self.assertEqual(messages, [])
        self.rebuilds(layer, raw)
        frame = mld_ipv6(raw, declared)
        packet = IPv6(io.BytesIO(frame), len(frame))
        with reported() as rebuilt:
            again = IPv6.from_data(packet.info)
            self.assertEqual(bytes(again).hex(), frame.hex())
        self.assertEqual(rebuilt, [])
        self.assertEqual(again.info, packet.info)
        return layer.info


class QueryTests(CaptureCutTestCase):
    """An MLDv2 Query the capture cuts inside its source list."""

    def test_scapy_reads_the_whole_addresses_captured(self) -> None:
        for count, sources in QUERIES:
            whole = query(count, sources)
            for cut in range(28, min(28 + 16 * count, len(whole))):
                part = whole[:cut]
                with self.subTest(count=count, sources=sources.hex(), cut=cut), mimic('scapy'):
                    info = self.cut(part, len(whole))
                    # RFC 9777 section 5.1.10: the Number of Sources as on the wire
                    self.assertEqual(info.num_sources, count)
                    self.assertEqual(info.sources, addresses(part[28:], count))
                    # the octets of the source the capture ends inside are the Query's data
                    self.assertEqual(info.data.hex(), part[28 + 16 * held(part[28:], count):].hex())

    def test_the_others_keep_the_short_read(self) -> None:
        whole = query(2, SOURCE_1 + SOURCE_2)
        for cut in (36, 44, 52):
            part = whole[:cut]
            with mimic(None):
                unset, _ = self.read(part, framed=True, declared=len(whole))
            # the source the capture ends inside is read with its missing octets as zeros
            self.assertEqual((len(unset.info.sources), unset.info.data), (-(-(cut - 28) // 16), b''))
            self.assertIsNotNone(unset.info.get('__short_read__'))
            for value in OTHERS:
                with self.subTest(cut=cut, mimic=value), mimic(value):
                    layer, _ = self.read(part, framed=True, declared=len(whole))
                    self.assertEqual(layer.info, unset.info)
                    self.rebuilds(layer, part)

    def test_a_cut_ahead_of_the_list_keeps_the_short_read(self) -> None:
        whole = query(2, SOURCE_1 + SOURCE_2)
        for cut in (6, 20, 24, 25, 27):
            part = whole[:cut]
            with mimic(None):
                unset, _ = self.read(part, framed=True, declared=len(whole))
            with self.subTest(cut=cut), mimic('scapy'):
                layer, messages = self.read(part, framed=True, declared=len(whole))
                self.assertEqual(messages, [])
                self.assertEqual(layer.info, unset.info)
                self.rebuilds(layer, part)


class ReportTests(CaptureCutTestCase):
    """An MLDv2 Report the capture cuts inside a record's source list or Auxiliary Data."""

    def test_scapy_reads_a_cut_list_as_the_octets_captured(self) -> None:
        for cut in LISTED:
            part = WHOLE[:cut]
            with self.subTest(cut=cut), mimic('scapy'):
                info = self.cut(part, len(WHOLE))
                self.assertEqual(info.num_records, 2)
                records = info.records
                if cut < 48:
                    # the first record's sources, then the octets its Aux Data Len counts of those left
                    self.assertEqual(len(records), 1)
                    whole = held(part[28:], 1)
                    self.assertEqual(records[0].sources, addresses(part[28:], 1))
                    aux = part[28 + 16 * whole:][:4]
                    rest = part[28 + 16 * whole + len(aux):]
                else:
                    # the first record whole, then the second's sources, which counts no Auxiliary Data
                    self.assertEqual(len(records), 2)
                    self.assertEqual((records[0].sources, records[0].aux_data),
                                     (addresses(SOURCE_2, 1), b'AUX!'))
                    self.assertEqual(records[1].sources, addresses(part[68:], 2))
                    aux, rest = b'', part[68 + 16 * held(part[68:], 2):]
                self.assertEqual(records[-1].aux_data.hex(), aux.hex())
                self.assertEqual(info.data.hex(), rest.hex())

    def test_scapy_reads_a_cut_at_a_list_or_record_boundary(self) -> None:
        for cut, sources, aux in BOUNDARIES:
            with self.subTest(cut=cut), mimic('scapy'):
                info = self.cut(WHOLE[:cut], len(WHOLE))
                # the first record alone, its sources and Auxiliary Data the octets captured
                self.assertEqual((info.num_records, len(info.records)), (2, 1))
                self.assertEqual((info.records[0].num_sources, info.records[0].sources, info.records[0].aux_data),
                                 (1, sources, aux))
                self.assertEqual(info.data, b'')

    def test_scapy_reads_the_auxiliary_data_captured(self) -> None:
        message = report(record(1, SOURCE_1, 4) + AUX)
        for captured in range(44, len(message)):
            with self.subTest(captured=captured), mimic('scapy'):
                info = self.cut(message[:captured], len(message))
                # the octets captured, as Scapy's ``StrLenField`` reads them: ``b'AU'`` cut after ``AU``
                self.assertEqual((info.records[0].aux_data_len, info.records[0].aux_data), (4, AUX[:captured - 44]))
                self.assertEqual(info.data, b'')

    def test_a_cut_ahead_of_a_list_keeps_the_short_read(self) -> None:
        for cut in AHEAD:
            with mimic(None):
                unset, _ = self.read(WORDS[:cut], framed=True, declared=len(WORDS))
            part = WHOLE[:cut]
            with self.subTest(cut=cut), mimic('scapy'):
                layer, messages = self.read(part, framed=True, declared=len(WHOLE))
                self.assertEqual(messages, [])
                info = layer.info
                self.assertIsNotNone(info.get('__short_read__'))
                # the record the capture ends inside is read with its missing octets as zeros, as unset
                self.assertEqual(len(info.records), len(unset.info.records))
                self.assertEqual([each.sources for each in info.records],
                                 [each.sources for each in unset.info.records])
                self.assertEqual([each.aux_data for each in info.records],
                                 [each.aux_data for each in unset.info.records])
                self.assertEqual(info.data, unset.info.data)
                self.rebuilds(layer, part)

    def test_the_others_keep_the_short_read(self) -> None:
        for cut in (33, 44, 46, 76, 92):
            part = WORDS[:cut]
            with mimic(None):
                unset, _ = self.read(part, framed=True, declared=len(WORDS))
            self.assertIsNotNone(unset.info.get('__short_read__'))
            # the Auxiliary Data the capture cuts, or the record whose sources it does, reads as zeros
            self.assertEqual(len(unset.info.records[-1].aux_data), 4 if cut < 48 else 0)
            self.assertEqual(unset.info.data, b'')
            for value in OTHERS:
                with self.subTest(cut=cut, mimic=value), mimic(value):
                    layer, _ = self.read(part, framed=True, declared=len(WORDS))
                    self.assertEqual(layer.info, unset.info)
                    self.rebuilds(layer, part)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(ReadTestCase):
    """Scapy itself reads each cut as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def theirs(self, raw: bytes, declared: int) -> 'tuple[Any, bytes]':
        """Scapy's reading of ``raw`` behind IPv6 declaring ``declared`` octets, and its ``Raw``."""
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLQuery2, ICMPv6MLReport2, IPv6
        from scapy.packet import Raw

        message = IPv6(mld_ipv6(raw, declared)).payload
        data = message[Raw].load if Raw in message else b''
        if isinstance(message, ICMPv6MLQuery2):
            return (message.sources_number, message.sources), data
        self.assertIsInstance(message, ICMPv6MLReport2)
        # each record carries the next as its payload, as its ``default_payload_class`` has it
        records = []  # type: list[tuple[int, list[str], bytes]]
        layer = message.records[0] if message.records else None  # type: Any
        while isinstance(layer, ICMPv6MLDMultAddrRec):
            records.append((layer.sources_number, layer.sources, layer.auxdata))
            layer = layer.payload
        return records, data

    def ours(self, raw: bytes, declared: int) -> 'tuple[Any, bytes]':
        """The mimic's reading of ``raw`` behind IPv6 declaring ``declared`` octets, as :meth:`theirs`."""
        with mimic('scapy'):
            layer, _ = self.read(raw, framed=True, declared=declared)
        info = layer.info
        if 'records' not in info:
            return (info.num_sources, [str(each) for each in info.sources]), info.data
        return [(each.num_sources, [str(source) for source in each.sources], each.aux_data)
                for each in info.records], info.data

    def test_mldv2_query(self) -> None:
        for count, sources in QUERIES:
            whole = query(count, sources)
            for cut in range(28, min(28 + 16 * count, len(whole))):
                with self.subTest(count=count, sources=sources.hex(), cut=cut):
                    self.assertEqual(self.theirs(whole[:cut], len(whole)), self.ours(whole[:cut], len(whole)))

    def test_mldv2_report(self) -> None:
        cases = [(WHOLE, cut) for cut in sorted({*LISTED, *(cut for cut, _, _ in BOUNDARIES)})]
        message = report(record(1, SOURCE_1, 4) + AUX)
        cases += [(message, captured) for captured in range(44, len(message))]
        for raw, cut in cases:
            with self.subTest(raw=raw.hex(), cut=cut):
                self.assertEqual(self.theirs(raw[:cut], len(raw)), self.ours(raw[:cut], len(raw)))


if __name__ == '__main__':
    unittest.main()
