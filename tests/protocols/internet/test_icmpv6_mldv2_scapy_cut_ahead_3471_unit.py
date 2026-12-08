# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an MLDv2 message the capture cuts ahead of a list reads as Scapy 2.8.0 does.

GitHub issue #3471, after #3436. Scapy 2.8.0's ``IPv6.extract_padding`` (``scapy/layers/inet6.py``)
gives the octets captured as the whole message, which ``_IPv6GuessPayload`` reads as ``Raw`` where
they are fewer than 24 of a Query (RFC 9777 section 5.1) or 8 of a Report (RFC 9777 section 5.2),
and as ``ICMPv6MLQuery``, MLDv1's, where they are 24 to 27 of a Query, the rest a ``Raw``.
``ICMPv6MLReport2`` reads no record from fewer than 20 octets, which are a ``Raw`` past the records
before. Under ``scapy``, such a message is refused, kept as ``Raw`` behind IPv6, such a Query is
MLDv1's, and the records end where the capture leaves too few octets for one, the rest the Report's
``data``; each reads silently and rebuilds byte-exactly, framed and on its own. The other values keep
the built-in short read. Where Scapy is installed, it reads every cut as ``scapy_reading`` does,
on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic, query
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import LEADING, LEADING_OCTETS, record, report

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one process variable's switch at four sites, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The values other than ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: A Query of two sources (RFC 9777 section 5.1): its sources from octet 28.
QUERY = query(2, SOURCE_1 + SOURCE_2)

#: The two-record Report of the issue, its Aux Data Len counting octets as Scapy 2.8.0 does
#: (#3435): records at octets 8 and 48, their sources from 28 and 68.
REPORT = report(LEADING_OCTETS, record(2, SOURCE_1 + SOURCE_2))

#: ``REPORT`` as the other values count its Aux Data Len, in 32-bit words.
WORDS = report(LEADING, record(2, SOURCE_1 + SOURCE_2))

#: The cuts of ``QUERY`` ahead of its sources, and of ``REPORT`` ahead of either record's.
QUERY_AHEAD = range(1, 28)
REPORT_AHEAD = (*range(1, 28), *range(49, 68))


def addresses(octets: bytes, count: int) -> 'tuple[str, ...]':
    """The whole addresses ``octets`` holds, up to ``count``."""
    return tuple(str(ipaddress.IPv6Address(octets[16 * index:16 * index + 16]))
                 for index in range(min(count, len(octets) // 16)))


def scapy_reading(raw: bytes) -> 'Optional[tuple[Any, ...]]':
    """How Scapy 2.8.0 reads ``raw`` as a whole Query or Report: ``None`` for a ``Raw``.

    A Query is ``('v1', group, data)`` or ``('v2', count, sources, data)``, a Report
    ``('report', count, records, data)``, each record its type, Aux Data Len, Number of Sources,
    group, sources and Auxiliary Data, and ``data`` the octets past them, which Scapy leaves as
    ``Raw``.

    """
    if raw[0] == 130:
        if len(raw) < 24:
            return None
        group = str(ipaddress.IPv6Address(raw[8:24]))
        if len(raw) < 28:
            return 'v1', group, raw[24:]
        count = int.from_bytes(raw[26:28], 'big')
        sources = addresses(raw[28:], count)
        return 'v2', count, sources, raw[28 + 16 * len(sources):]
    if len(raw) < 8:
        return None
    count, offset, records = int.from_bytes(raw[6:8], 'big'), 8, []
    # each record of 20 octets or more captured, its sources whole and its Auxiliary Data as captured
    while len(records) < count and len(raw) - offset >= 20:
        kind, aux_len, number = raw[offset], raw[offset + 1], int.from_bytes(raw[offset + 2:offset + 4], 'big')
        group = str(ipaddress.IPv6Address(raw[offset + 4:offset + 20]))
        sources = addresses(raw[offset + 20:], number)
        offset += 20 + 16 * len(sources)
        aux = raw[offset:offset + aux_len]
        offset += len(aux)
        records.append((kind, aux_len, number, group, sources, aux))
    return 'report', count, tuple(records), raw[offset:]


def ours(info: 'Any') -> 'tuple[Any, ...]':
    """``info`` of an ICMPv6 Query or Report, as ``scapy_reading`` gives it."""
    if info.type == 130:
        if info.version == 1:
            return 'v1', str(info.multicast_address), info.data
        return 'v2', info.num_sources, tuple(map(str, info.sources)), info.data
    return 'report', info.num_records, tuple(
        (int(each.record_type), each.aux_data_len, each.num_sources, str(each.multicast_address),
         tuple(map(str, each.sources)), each.aux_data) for each in info.records), info.data


class CutTestCase(unittest.TestCase):
    """Helpers: read a cut on its own and behind IPv6, and check each rebuild."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def framed(self, part: bytes, declared: int) -> 'tuple[Any, list[str]]':
        """``part`` read behind IPv6 declaring ``declared`` octets, and what it reports."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = mld_ipv6(part, declared)
        with reported() as messages:
            packet = IPv6(io.BytesIO(frame), len(frame))
        return packet, messages

    def frame_rebuilds(self, packet: 'Any', part: bytes, declared: int) -> None:
        """``packet``, behind which ``part`` is cut short of ``declared``, rebuilds byte-exactly."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with reported() as messages:
            again = IPv6.from_data(packet.info)
            self.assertEqual(bytes(again).hex(), mld_ipv6(part, declared).hex())
            self.assertEqual(again.info, packet.info)
        self.assertEqual(messages, [])

    def rebuilds(self, layer: 'Any', part: bytes) -> None:
        """``layer`` rebuilds as ``part`` from its data and from ``dict``, reporting nothing."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = ICMPv6.from_data(data)
                self.assertEqual(bytes(again).hex(), part.hex())
                self.assertEqual(again.info, layer.info)
            self.assertEqual(messages, [])


class ScapyTests(CutTestCase):
    """Under ``scapy``, every cut reads as Scapy 2.8.0 reads the octets captured."""

    def sweep(self, whole: bytes) -> None:
        """Each cut of ``whole``, behind IPv6 declaring it whole and on its own."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for cut in range(1, len(whole)):
            part, expected = whole[:cut], scapy_reading(whole[:cut])
            with self.subTest(cut=cut, framed=True), mimic('scapy'):
                packet, messages = self.framed(part, len(whole))
                self.assertEqual(messages, [])
                layer = packet.payload
                if expected is None:
                    # a handled refusal: the octets captured kept as ``Raw``, quietly
                    self.assertNotIsInstance(layer, ICMPv6)
                    self.assertEqual(bytes(layer).hex(), part.hex())
                else:
                    self.assertIsInstance(layer, ICMPv6)
                    self.assertEqual(ours(layer.info), expected)
                    self.rebuilds(layer, part)
                self.frame_rebuilds(packet, part, len(whole))
            with self.subTest(cut=cut, framed=False), mimic('scapy'):
                if expected is None:
                    with reported(), self.assertRaisesRegex(ProtocolError, 'message cut short'):
                        ICMPv6(io.BytesIO(part), cut)
                    continue
                with reported() as messages:
                    layer = ICMPv6(io.BytesIO(part), cut)
                self.assertEqual(messages, [])
                self.assertEqual(ours(layer.info), expected)
                self.rebuilds(layer, part)

    def test_every_cut_of_a_query(self) -> None:
        self.sweep(QUERY)

    def test_every_cut_of_a_report(self) -> None:
        self.sweep(REPORT)

    def test_a_message_short_of_its_fixed_header_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 9777: a Query's Multicast Address ends 24 octets in, a Report's Number of Records 8
        for whole, header in ((QUERY, 24), (REPORT, 8)):
            with self.subTest(whole=whole[:1].hex()), mimic('scapy'):
                refused, read = whole[:header - 1], whole[:header]
                self.assertNotIsInstance(self.framed(refused, len(whole))[0].payload, ICMPv6)
                self.assertIsInstance(self.framed(read, len(whole))[0].payload, ICMPv6)
                with reported(), self.assertRaisesRegex(ProtocolError, f'{header - 1} octet'):
                    ICMPv6(io.BytesIO(refused), len(refused))
                self.assertEqual(len(ICMPv6(io.BytesIO(read), len(read))), header)

    def test_a_query_of_24_to_27_octets_is_mldv1s(self) -> None:
        for cut in range(24, 28):
            with self.subTest(cut=cut), mimic('scapy'):
                packet, _ = self.framed(QUERY[:cut], len(QUERY))
                info = packet.payload.info
                # RFC 2710 section 3: the group, then the octets past the 24 as the message's data
                self.assertEqual((info.version, info.max_resp_delay, info.multicast_address),
                                 (1, 0x8123, ipaddress.IPv6Address('ff02::1:3')))
                self.assertEqual((info.data, info.length), (QUERY[24:cut], len(QUERY)))
                self.assertIsNotNone(info.get('__short_read__'))

    def test_too_few_octets_for_a_record_are_the_reports_data(self) -> None:
        first = (4, 4, 1, 'ff02::1:3', (str(ipaddress.IPv6Address(SOURCE_2)),), b'AUX!')
        for cut, records in ((9, ()), (27, ()), (49, (first,)), (67, (first,))):
            start = 48 if records else 8
            with self.subTest(cut=cut), mimic('scapy'):
                packet, _ = self.framed(REPORT[:cut], len(REPORT))
                info = packet.payload.info
                # the issue's example at cut 9: Number of Records 2, no record, a tail of ``01``
                self.assertEqual(ours(info), ('report', 2, records, REPORT[start:cut]))
                # the cut, on the message body past the ICMPv6 header's 4 octets
                self.assertEqual(info.get('__short_read__'), ('data', cut - 4))

    def test_a_whole_message_is_the_control(self) -> None:
        for whole in (QUERY, REPORT):
            with self.subTest(whole=whole.hex()), mimic('scapy'):
                packet, messages = self.framed(whole, len(whole))
                self.assertEqual(messages, [])
                self.assertEqual(ours(packet.payload.info), scapy_reading(whole))
                self.assertIsNone(packet.payload.info.get('__short_read__'))
                self.rebuilds(packet.payload, whole)


class TheOthersTests(CutTestCase):
    """Every other value keeps the built-in short read of a cut ahead of a list."""

    def test_the_others_keep_the_short_read(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for whole, cuts in ((QUERY, QUERY_AHEAD), (WORDS, REPORT_AHEAD)):
            for cut in cuts:
                part = whole[:cut]
                with mimic(None):
                    unset, _ = self.framed(part, len(whole))
                # the ICMPv6 header the capture ends inside is kept as ``Raw``, as for any message
                self.assertEqual(isinstance(unset.payload, ICMPv6), cut >= 4)
                if cut >= 4:
                    self.assertIsNotNone(unset.payload.info.get('__short_read__'))
                for value in OTHERS:
                    with self.subTest(whole=whole[:1].hex(), cut=cut, mimic=value), mimic(value):
                        packet, messages = self.framed(part, len(whole))
                        self.assertEqual(messages, [])
                        self.assertEqual(packet.info, unset.info)
                        if cut >= 4:
                            self.rebuilds(packet.payload, part)
                        self.frame_rebuilds(packet, part, len(whole))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads each cut as ``scapy_reading`` does."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def theirs(self, raw: bytes, declared: int) -> 'Optional[tuple[Any, ...]]':
        """Scapy's reading of ``raw`` behind IPv6 declaring ``declared`` octets, as ``scapy_reading``."""
        from scapy.layers.inet6 import ICMPv6MLDMultAddrRec, ICMPv6MLQuery, ICMPv6MLQuery2, ICMPv6MLReport2, IPv6
        from scapy.packet import Raw

        message = IPv6(mld_ipv6(raw, declared)).payload
        if isinstance(message, Raw):
            return None
        data = message[Raw].load if Raw in message else b''
        if isinstance(message, ICMPv6MLQuery2):
            return 'v2', message.sources_number, tuple(message.sources), data
        if isinstance(message, ICMPv6MLQuery):
            return 'v1', message.mladdr, data
        self.assertIsInstance(message, ICMPv6MLReport2)
        # each record carries the next as its payload, as its ``default_payload_class`` has it
        records = []  # type: list[tuple[Any, ...]]
        layer = message.records[0] if message.records else None  # type: Any
        while isinstance(layer, ICMPv6MLDMultAddrRec):
            records.append((layer.rtype, layer.auxdata_len, layer.sources_number, layer.dst,
                            tuple(layer.sources), layer.auxdata))
            layer = layer.payload
        return 'report', message.records_number, tuple(records), data

    def test_every_cut(self) -> None:
        for whole in (QUERY, REPORT):
            for cut in range(1, len(whole) + 1):
                with self.subTest(whole=whole[:1].hex(), cut=cut):
                    self.assertEqual(self.theirs(whole[:cut], len(whole)), scapy_reading(whole[:cut]))


if __name__ == '__main__':
    unittest.main()
