# -*- coding: utf-8 -*-
"""An MLDv2 Query whose Number of Sources runs past the message is no cut (GitHub issue #3418).

RFC 9777 section 5.1.10 has Number of Sources count the Source Addresses that follow, so
a count past a message that ends there breaks the layout rather than marking a capture
cut. Unset, such a Query behind IPv6 reads the whole sources the message holds and the
octets of one it ends inside as its ``data``, warns once through ``nonconforming``,
rebuilds byte-exactly, and is refused on a fresh construction (#3234). As #3407's
``wireshark`` rule does, the first source the data does not hold tells the two apart: one
past the message's length breaks the layout, and one inside it is the capture's cut,
which stays a short read. On its own the end of the data is a cut (#2880), so there it
stays one. ``dpkt`` is as unset, as DPKT 1.9.8 reads no MLD message; ``wireshark``
refuses the parse and ``scapy`` reads and builds it silently, as
``test_icmpv6_scapy_address_lists_3407_unit.py`` checks. Every case builds its own octets,
so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import GROUP, SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case, under a process variable.
__tier__ = 'LATEST'

#: Whether DPKT is installed, for :meth:`CountPastTheMessageTests.test_the_installed_dpkt_reads_no_mld_message`.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: The values that follow the RFC here.
UNSET = (None, 'dpkt')

#: MLDv2 Queries' Number of Sources, and the octets the message holds past it: the issue's
#: one source of three first.
PAST = (
    (3, SOURCE_1),
    (2, SOURCE_1),
    (2, SOURCE_1 + SOURCE_2[:8]),
    (1, SOURCE_1[:8]),
    (2, b''),
    (3, SOURCE_1 + SOURCE_2 + b'abcd'),
)

#: Fields of an MLDv2 Query built here, as :func:`query` builds them.
FIELDS = {'version': 2, 'max_resp_code': 0x8123, 'multicast_address': 'ff02::1:3', 's_flag': True,
          'qrv': 2, 'qqic': 125}


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def query(count: int, sources: bytes) -> bytes:
    """An MLDv2 Query (RFC 9777 section 5.1) of group ff02::1:3, counting ``count``, then ``sources``."""
    return (bytes.fromhex('8200' 'abcd' '8123' '0000') + GROUP + bytes.fromhex('0a' '7d')
            + count.to_bytes(2, 'big') + sources)


def past(count: int, length: int) -> str:
    """What a count of ``count`` past a message of ``length`` octets is warned of or refused."""
    return f'ICMPv6: [TypeNo 130] invalid num_sources: {count} source(s) run past the {length} octet(s) of the message'


def once(count: int, length: int) -> 'list[str]':
    """:func:`past` warned of once, on the ``pcapkit`` logger and then through :mod:`warnings`."""
    return [f'logged: {past(count, length)}', f'warned: {past(count, length)}']


class CountPastTheMessageTests(unittest.TestCase):
    """A count past the message under each value, and the capture cut it is told from."""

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
                raw = query(count, sources)
                whole = len(sources) // 16
                with self.subTest(mimic=value, count=count, sources=sources.hex()), mimic(value):
                    layer, messages = self.read(raw, framed=True)
                    # one warning, and none that the packet length runs negative
                    self.assertEqual(messages, once(count, len(raw)))
                    info = layer.info
                    self.assertIsNone(info.get('__short_read__'))
                    # RFC 9777 section 5.1.10: the count as on the wire, past the sources held
                    self.assertEqual((info.num_sources, info.length), (count, len(raw)))
                    self.assertEqual(info.sources, tuple(ipaddress.IPv6Address(sources[16 * index:16 * index + 16])
                                                         for index in range(whole)))
                    self.assertEqual(info.data.hex(), sources[16 * whole:].hex())
                    self.rebuilds(layer, raw, messages)

    def test_on_its_own_the_end_of_the_data_is_a_cut(self) -> None:
        for value in UNSET:
            for count, sources in PAST:
                raw = query(count, sources)
                with self.subTest(mimic=value, count=count, sources=sources.hex()), mimic(value):
                    layer, messages = self.read(raw, framed=False)
                    self.assertFalse([message for message in messages if 'invalid num_sources' in message])
                    self.assertIsNotNone(layer.info.get('__short_read__'))
                    self.assertEqual(len(layer.info.sources), min(count, -(-len(sources) // 16)))
                    with reported():
                        self.assertEqual(bytes(type(layer).from_data(layer.info)).hex(), raw.hex())

    def test_behind_ipv6_the_frame_rebuilds(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        raw = query(3, SOURCE_1)
        frame = mld_ipv6(raw, len(raw))
        for value in UNSET:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    packet = IPv6(io.BytesIO(frame), len(frame))
                with reported() as rebuilt:
                    again = IPv6.from_data(packet.info)
                self.assertEqual(str(packet.protochain), 'IPv6:ICMPv6')
                self.assertEqual(bytes(again).hex(), frame.hex())
                self.assertEqual(parsed, once(3, 44))
                self.assertEqual(set(rebuilt), set(parsed))

    def test_a_fresh_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        built = 'ICMPv6: [TypeNo 130] invalid num_sources: 3 source(s) run past the 16 octet(s) built'
        raw = query(3, SOURCE_1)
        for value in (*UNSET, 'wireshark'):
            with self.subTest(mimic=value, given='fields'), mimic(value), reported():
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                    ICMPv6.from_fields(type=130, checksum=b'\xab\xcd',
                                       body=dict(FIELDS, num_sources=3, sources=[SOURCE_1]))
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(built)}$'):
                    object.__new__(ICMPv6).make(type=130, checksum=b'\xab\xcd',
                                                body=dict(FIELDS, num_sources=3, sources=[SOURCE_1]))
            # parsed data given to a construction holds to the rule too
            with self.subTest(mimic=value, given='data'):
                with mimic(None):
                    info = self.read(raw, framed=True)[0].info
                with mimic(value), reported(), self.assertRaisesRegex(ProtocolError, re.escape(past(3, 44))):
                    ICMPv6.from_fields(type=130, checksum=b'\xab\xcd', body=info)
        with mimic('scapy'), reported() as messages:
            made = ICMPv6.from_fields(type=130, checksum=b'\xab\xcd',
                                      body=dict(FIELDS, num_sources=3, sources=[SOURCE_1]))
        self.assertEqual((bytes(made).hex(), messages), (raw.hex(), []))

    def test_a_count_the_data_holds_is_built(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # sixteen octets of data hold the second source the count names
        raw = query(2, SOURCE_1 + SOURCE_2)
        for value in (*UNSET, 'wireshark', 'scapy'):
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                made = ICMPv6.from_fields(type=130, checksum=b'\xab\xcd',
                                          body=dict(FIELDS, num_sources=2, sources=[SOURCE_1], data=SOURCE_2))
                self.assertEqual(bytes(made).hex(), raw.hex())
                layer = ICMPv6(io.BytesIO(bytes(made)), len(raw))
                self.assertEqual((layer.info.num_sources, len(layer.info.sources), layer.info.data), (2, 2, b''))
            self.assertEqual(messages, [])

    def test_a_capture_cut_stays_a_short_read(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # Number of Sources, the sources the message declares, the octets of them captured (-1 cuts
        # Number of Sources itself), and whether the first source not captured runs past the message
        for count, sources, captured, overrun in (
                (2, SOURCE_1, -1, False), (2, b'', -1, False),
                (2, SOURCE_1, 8, False), (2, SOURCE_1, 16, True), (2, SOURCE_1 + SOURCE_2[:8], 20, True),
                (2, SOURCE_1 + SOURCE_2, 20, False), (3, SOURCE_1 + SOURCE_2, 24, False),
                (3, SOURCE_1 + SOURCE_2, 32, True), (2, SOURCE_1[:8], 4, True)):
            whole = query(count, sources)
            part = whole[:28 + captured]
            for value in UNSET:
                with self.subTest(count=count, sources=len(sources), captured=captured, mimic=value), mimic(value):
                    layer, messages = self.read(part, framed=True, declared=len(whole))
                    if part == whole:
                        self.assertEqual(messages, once(count, len(whole)) if overrun else [])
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

    def test_a_cut_rebuilds_behind_ipv6_under_every_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # Number of Sources, the sources the message declares, and the octets of them captured: the
        # two cuts of #3433 first, then cuts inside Number of Sources, at it, and inside the group
        for count, sources, captured in (
                (3, SOURCE_1 + SOURCE_2, 24), (2, SOURCE_1, 8), (2, SOURCE_1, -1), (2, SOURCE_1, -4),
                (2, SOURCE_1, -10), (3, SOURCE_1 + SOURCE_2, 0), (2, SOURCE_1 + SOURCE_2[:8], 20)):
            message = query(count, sources)
            frame = mld_ipv6(message, len(message))[:40 + 28 + captured]
            for value in (*UNSET, 'wireshark', 'scapy'):
                with self.subTest(count=count, sources=len(sources), captured=captured, mimic=value), mimic(value):
                    with reported() as parsed:
                        packet = IPv6(io.BytesIO(frame), len(frame))
                    # wireshark refuses the last, whose first source not captured runs past the message, and
                    # scapy a capture of fewer than 24 octets, as Scapy 2.8.0 reads it as ``Raw`` (#3471)
                    refused = value == 'wireshark' and captured == 20 or value == 'scapy' and captured < -4
                    self.assertEqual(isinstance(packet.payload, ICMPv6), not refused)
                    if not isinstance(packet.payload, ICMPv6):
                        continue
                    self.assertIsNotNone(packet.payload.info.get('__short_read__'))
                    # the frame rebuilt reads the payload made from its data model (#3433)
                    with reported() as rebuilt:
                        again = IPv6.from_data(packet.info)
                    self.assertEqual((bytes(again).hex(), set(rebuilt)), (frame.hex(), set(parsed)))
                    with reported():
                        self.assertEqual(again.info, packet.info)

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_installed_dpkt_reads_no_mld_message(self) -> None:
        from dpkt.icmp6 import ICMP6

        # DPKT 1.9.8: ``ICMP6._typesw`` holds no type 130, so ``unpack`` keeps the body as octets
        raw = query(3, SOURCE_1)
        self.assertEqual(ICMP6(raw).data, raw[4:])


if __name__ == '__main__':
    unittest.main()
