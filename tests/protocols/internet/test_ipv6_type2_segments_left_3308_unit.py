# -*- coding: utf-8 -*-
"""An IPv6-Route Type 2 header whose Segments Left is not 1 warns and reads on (GitHub issue #3308).

RFC 6275 section 6.4.1 fixes Segments Left at 1, a value rule read on through
:mod:`pcapkit.utilities.conformance` (#3234): a parse warns once, a rebuild gives the
octets back and warns as its parse did, and a construction is refused. Each was read
and built silently, as only Hdr Ext Len was checked (#3270).

Under ``PCAPKIT_MIMIC`` each engine is followed as the Mimic Mode table has it:
``wireshark`` is as unset, as ``dissect_routing6_mipv6`` in ``dissectors/packet-ipv6.c``
reads on but flags it with warning-level expert info (#3316), and ``dpkt`` and
``scapy`` read and build it silently, as ``dpkt/ip6.py`` and ``scapy/layers/inet6.py``
read it as a plain octet. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import ipaddress
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: A home address.
HOME = '2001:db8::1'
#: Segments Left values other than 1.
SEG_LEFT = (0, 2, 255)
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')
#: The engines that read and build it silently.
SILENT = ('dpkt', 'scapy')


def type2(seg_left: int, hdr_ext_len: int = 2) -> bytes:
    """A Type 2 Routing header, next header TCP, cut or extended to ``hdr_ext_len``."""
    data = b'\x00' * 4 + ipaddress.ip_address(HOME).packed + b'\xab' * 16
    return (bytes([6, hdr_ext_len, 2, seg_left]) + data)[:8 + 8 * hdr_ext_len]


def warning(seg_left: int) -> str:
    """What a Segments Left of ``seg_left`` is warned of."""
    return f'IPv6-Route: [TypeNo 2] invalid format: Segments Left {seg_left}, not 1'


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def read(cls: 'Any', data: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``data`` as ``cls`` and rebuild it, each with what it warned of."""
    with warnings.catch_warnings(record=True) as parsed:
        warnings.simplefilter('always')
        proto = cls(data)
    with warnings.catch_warnings(record=True) as rebuilt:
        warnings.simplefilter('always')
        octets = cls.from_data(proto.info).data
    return proto, [str(item.message) for item in parsed], octets, [str(item.message) for item in rebuilt]


class Type2SegmentsLeftTests(unittest.TestCase):
    """A Type 2 Segments Left other than 1 is warned of, and refused on a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for seg_left in SEG_LEFT:
            data = type2(seg_left) + TCP
            with self.subTest(seg_left=seg_left):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt), ([warning(seg_left)], [warning(seg_left)]))
                self.assertEqual((proto.info.seg_left, str(proto.info.ip)), (seg_left, HOME))
                self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')
                self.assertEqual(octets.hex(), data.hex())

    def test_under_ipv6_the_chain_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for seg_left in SEG_LEFT:
            data = wire.ipv6(type2(seg_left) + TCP, nxt=43)
            with self.subTest(seg_left=seg_left):
                proto, parsed, octets, rebuilt = read(IPv6, data)
                self.assertEqual(str(proto.protochain), 'IPv6:IPv6-Route:TCP')
                # an IPv6 rebuild reads its extension headers again, as for a Hdr Ext Len (#3270)
                self.assertEqual((parsed, set(rebuilt)), ([warning(seg_left)], {warning(seg_left)}))
                self.assertEqual(octets.hex(), data.hex())

    def test_a_hdr_ext_len_is_warned_of_first(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        data = type2(0, hdr_ext_len=4) + TCP
        _, parsed, octets, rebuilt = read(IPv6_Route, data)
        expected = ['IPv6-Route: [TypeNo 2] invalid format: Hdr Ext Len 4, not 2', warning(0)]
        self.assertEqual((parsed, rebuilt), (expected, expected))
        self.assertEqual(octets.hex(), data.hex())

    def test_one_the_capture_cut_is_not_checked(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # a cut before Segments Left reads it as 0, and leaves nothing to report; one after it does not
        for data, read_as, reported in ((type2(1)[:3], 0, []), (type2(2)[:4], 2, [warning(2)] * 2),
                                        (type2(2)[:20], 2, [warning(2)] * 2)):
            with self.subTest(cut=len(data)):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual([item for item in parsed + rebuilt if 'Segments Left' in item], reported)
                self.assertEqual((proto.info.seg_left, octets.hex()), (read_as, data.hex()))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for seg_left in SEG_LEFT:
            for label, kwargs in (('fields', {'data': {'ip': HOME}}),
                                  ('octets', {'data': type2(seg_left)[4:]})):
                with self.subTest(seg_left=seg_left, data=label):
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warning(seg_left))}$'):
                        IPv6_Route.from_fields(next=6, type=2, seg_left=seg_left, payload=TCP, **kwargs)
        # ``make`` defaults Segments Left to 0
        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warning(0))}$'):
            IPv6_Route.from_fields(next=6, type=2, data={'ip': HOME})

    def test_wireshark_warns_and_refuses_a_construction_as_unset(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for seg_left in SEG_LEFT:
            data = type2(seg_left) + TCP
            with self.subTest(seg_left=seg_left), mimic('wireshark'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt), ([warning(seg_left)], [warning(seg_left)]))
                self.assertEqual((proto.info.seg_left, octets.hex()), (seg_left, data.hex()))
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warning(seg_left))}$'):
                    IPv6_Route.from_fields(next=6, type=2, seg_left=seg_left, data={'ip': HOME}, payload=TCP)

    def test_dpkt_and_scapy_read_and_build_it_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in SILENT:
            for seg_left in SEG_LEFT:
                data = type2(seg_left) + TCP
                with self.subTest(mimic=value, seg_left=seg_left), mimic(value):
                    proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                    self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                    self.assertEqual(proto.info.seg_left, seg_left)
                    with warnings.catch_warnings(record=True) as made:
                        warnings.simplefilter('always')
                        built = IPv6_Route.from_fields(next=6, type=2, seg_left=seg_left, data={'ip': HOME},
                                                       payload=TCP)
                    self.assertEqual((built.data.hex(), [str(item.message) for item in made]), (data.hex(), []))

    def test_both_rules_follow_the_engine(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # dpkt accepts both; Wireshark is as unset on both, as for a Hdr Ext Len above 2
        data = type2(0, hdr_ext_len=4) + TCP
        for value, expected in (('dpkt', []),
                                ('wireshark', ['IPv6-Route: [TypeNo 2] invalid format: Hdr Ext Len 4, not 2',
                                               warning(0)])):
            with self.subTest(mimic=value), mimic(value):
                _, parsed, octets, _ = read(IPv6_Route, data)
                self.assertEqual((parsed, octets.hex()), (expected, data.hex()))

    def test_segments_left_1_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        data = type2(1) + TCP
        for value in (None, *ENGINES):
            with self.subTest(mimic=value), mimic(value):
                _, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                built = IPv6_Route.from_fields(next=6, type=2, seg_left=1, data={'ip': HOME}, payload=TCP)
                self.assertEqual(built.data.hex(), data.hex())

    def test_another_routing_type_is_not_checked(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for type_, data in ((0, {'ip': [HOME]}), (3, {'ip': [HOME]})):
            with self.subTest(type=type_):
                with warnings.catch_warnings(record=True) as made:
                    warnings.simplefilter('always')
                    built = IPv6_Route.from_fields(next=6, type=type_, seg_left=0, data=data, payload=TCP)
                self.assertEqual(([str(item.message) for item in made], built.info.seg_left), ([], 0))


if __name__ == '__main__':
    unittest.main()
