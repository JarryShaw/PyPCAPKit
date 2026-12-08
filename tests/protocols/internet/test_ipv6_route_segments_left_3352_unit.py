# -*- coding: utf-8 -*-
"""An IPv6-Route Type 0 or RPL header whose Segments Left exceeds n warns and reads on (GitHub issue #3352).

RFC 2460 section 4.4 has a node discard a Type 0 header whose Segments Left exceeds n,
Hdr Ext Len over 2, and RFC 6554 section 4.2 an RPL one whose Segments Left exceeds n
as its formula counts it, a value rule read on through
:mod:`pcapkit.utilities.conformance` (#3234): a parse warns once, a rebuild gives the
octets back and warns as its parse did, and a construction is refused. Each was read
and built silently, as only Type 2 was checked (#3308). An integer exceeds an n that
is not whole where it exceeds its floor, and the count rule (#3270) is warned of first.

Under ``PCAPKIT_MIMIC`` each engine is followed as the Mimic Mode table has it:
``wireshark`` is as unset where ``dissect_routing6_rt0`` or ``dissect_routing6_rpl`` in
``dissectors/packet-ipv6.c`` flags it with ``ei_ipv6_routing_invalid_segleft`` (#3316),
against the RPL count it truncates toward zero; ``dpkt`` and ``scapy`` read it as a
plain octet, Scapy 2.8.0 an odd Hdr Ext Len's too (#3405). Every case builds its own
octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')
#: Two addresses.
ADDRS = ('2001:db8::1', '2001:db8::2')


def source_route(seg_left: int, hdr_ext_len: int = 4) -> bytes:
    """A Type 0 Routing header, next header TCP, its addresses counting up."""
    return bytes([6, hdr_ext_len, 0, seg_left]) + bytes(4) + bytes(range(1, 8 * hdr_ext_len + 1))


def rpl(seg_left: int, hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int = 0) -> bytes:
    """An RPL Source Route header, next header TCP, its octets after the first word counting up."""
    return (bytes([6, hdr_ext_len, 3, seg_left, (cmpr_i << 4) | cmpr_e, pad << 4, 0, 0])
            + bytes(range(1, 8 * hdr_ext_len + 1)))


#: Headers whose n is whole, by case: the header for a Segments Left, and n.
WHOLE = {
    'Type 0, Hdr Ext Len 4': (source_route, 2),
    'RPL, Hdr Ext Len 4, CmprI 0, CmprE 0': (lambda seg_left: rpl(seg_left, 4, 0, 0), 2),
    # n is 4 where Hdr Ext Len over 2 is 2
    'RPL, Hdr Ext Len 4, CmprI 8, CmprE 8': (lambda seg_left: rpl(seg_left, 4, 8, 8), 4),
}  # type: dict[str, tuple[Callable[[int], bytes], int]]


def warning(type_: int, seg_left: int, count: int) -> str:
    """What a Segments Left of ``seg_left`` above ``count`` addresses is warned of."""
    return f'IPv6-Route: [TypeNo {type_}] invalid format: Segments Left {seg_left}, more than {count} address(es)'


def count_warning(hdr_ext_len: int) -> str:
    """What an RPL Hdr Ext Len giving no whole count is warned of (#3270)."""
    return f'IPv6-Route: [TypeNo 3] invalid format: Hdr Ext Len {hdr_ext_len} gives no whole number of addresses'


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


def construct(route: bytes) -> 'tuple[Any, list[str]]':
    """Construct ``route`` from its fields and octets, with what it warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with warnings.catch_warnings(record=True) as made:
        warnings.simplefilter('always')
        built = IPv6_Route.from_fields(next=6, type=route[2], seg_left=route[3], data=route[4:], payload=TCP)
    return built, [str(item.message) for item in made]


class SegmentsLeftTests(unittest.TestCase):
    """A Segments Left above n is warned of, and refused on a construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, (make, count) in WHOLE.items():
            for seg_left in (count + 1, 255):
                route = make(seg_left)
                data = route + TCP
                with self.subTest(case=label, seg_left=seg_left):
                    proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                    expected = [warning(route[2], seg_left, count)]
                    self.assertEqual((parsed, rebuilt), (expected, expected))
                    self.assertEqual((proto.info.seg_left, len(proto.info.ip)), (seg_left, count))
                    self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')
                    self.assertEqual(octets.hex(), data.hex())

    def test_under_ipv6_the_chain_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, (make, count) in WHOLE.items():
            route = make(count + 1)
            data = wire.ipv6(route + TCP, nxt=43)
            with self.subTest(case=label):
                proto, parsed, octets, rebuilt = read(IPv6, data)
                expected = warning(route[2], count + 1, count)
                self.assertEqual(str(proto.protochain), 'IPv6:IPv6-Route:TCP')
                # an IPv6 rebuild reads its extension headers again, as for a Type 2 one (#3308)
                self.assertEqual((parsed, set(rebuilt)), ([expected], {expected}))
                self.assertEqual(octets.hex(), data.hex())

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for label, (make, count) in WHOLE.items():
            route = make(count + 1)
            with self.subTest(case=label, data='octets'):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warning(route[2], count + 1, count))}$'):
                    construct(route)
        # a header made from its addresses holds as many as it is given
        for type_ in (0, 3):
            with self.subTest(type=type_, data='fields'):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warning(type_, 3, 2))}$'):
                    IPv6_Route.from_fields(next=6, type=type_, seg_left=3, data={'ip': list(ADDRS)}, payload=TCP)

    def test_up_to_n_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, (make, count) in WHOLE.items():
            for seg_left in range(count + 1):
                route = make(seg_left)
                data = route + TCP
                for value in (None, *ENGINES):
                    with self.subTest(case=label, seg_left=seg_left, mimic=value), mimic(value):
                        _, parsed, octets, rebuilt = read(IPv6_Route, data)
                        built, made = construct(route)
                        self.assertEqual((parsed, rebuilt, made), ([], [], []))
                        self.assertEqual((octets.hex(), built.data.hex()), (data.hex(), data.hex()))

    def test_a_count_not_whole_is_compared_by_its_floor(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # n is 3 1/3 and 1/2: the count rule is warned of first, and Segments Left against the floor
        for route, expected in ((rpl(3, 5, 4, 4), [count_warning(5)]),
                                (rpl(4, 5, 4, 4), [count_warning(5), warning(3, 4, 3)]),
                                (rpl(1, 1, 0, 0), [count_warning(1), warning(3, 1, 0)])):
            data = route + TCP
            with self.subTest(route=route.hex()):
                _, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), (expected, expected, data.hex()))
                if len(expected) == 1:
                    self.assertEqual(construct(route)[1], expected)
                    continue
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(expected[1])}$'):
                    construct(route)

    def test_one_the_capture_cut_is_not_checked(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # n is from Hdr Ext Len, so a Type 0 cut past Segments Left is checked; an RPL one is
        # not until the capture holds CmprI, CmprE and Pad, and one cut before Segments Left reads it as 0
        for route, count in ((source_route(3), 2), (rpl(3, 4, 0, 0), 2)):
            for cut in (3, 4, 5, 6, 20):
                data = route[:cut]
                checked = cut > 3 and (route[2] == 0 or cut > 5)
                with self.subTest(type=route[2], cut=cut):
                    proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                    self.assertEqual([item for item in parsed + rebuilt if 'Segments Left' in item],
                                     [warning(route[2], 3, count)] * 2 if checked else [])
                    self.assertEqual((proto.info.seg_left, octets.hex()), (3 if cut > 3 else 0, data.hex()))

    def test_wireshark_is_as_unset_where_it_flags_it(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for label, (make, count) in WHOLE.items():
            route = make(count + 1)
            data = route + TCP
            expected = warning(route[2], count + 1, count)
            with self.subTest(case=label), mimic('wireshark'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt), ([expected], [expected]))
                self.assertEqual((proto.info.seg_left, octets.hex()), (count + 1, data.hex()))
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(expected)}$'):
                    construct(route)

    def test_wireshark_truncates_the_rpl_count(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # by case: the header, what is warned of unset, and under Wireshark, whose count is 1, below
        # 0, 0 for a Hdr Ext Len of 0 and 0 truncated from -1
        cases = {
            'Hdr Ext Len 2, CmprE 1, Pad 4': (rpl(1, 2, 0, 1, 4), [count_warning(2), warning(3, 1, 0)], []),
            'Hdr Ext Len 1, CmprI 15': (rpl(1, 1, 15, 0), [count_warning(1), warning(3, 1, 0)], [count_warning(1)]),
            'Hdr Ext Len 0': (rpl(1, 0, 0, 0), [count_warning(0), warning(3, 1, 0)], [warning(3, 1, 0)]),
            'Hdr Ext Len 1, CmprI 8': (rpl(1, 1, 8, 0), [count_warning(1), warning(3, 1, 0)], [warning(3, 1, 0)]),
        }
        for label, (route, unset, flagged) in cases.items():
            data = route + TCP
            for value, expected in ((None, unset), ('wireshark', flagged)):
                with self.subTest(case=label, mimic=value), mimic(value):
                    _, parsed, octets, rebuilt = read(IPv6_Route, data)
                    self.assertEqual((parsed, rebuilt, octets.hex()), (expected, expected, data.hex()))
        with mimic('wireshark'):
            built, made = construct(cases['Hdr Ext Len 2, CmprE 1, Pad 4'][0])
        self.assertEqual((built.data.hex(), made), ((cases['Hdr Ext Len 2, CmprE 1, Pad 4'][0] + TCP).hex(), []))

    def test_dpkt_and_scapy_read_and_build_it_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in ('dpkt', 'scapy'):
            for label, (make, count) in WHOLE.items():
                route = make(count + 1)
                data = route + TCP
                with self.subTest(mimic=value, case=label), mimic(value):
                    proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                    built, made = construct(route)
                    self.assertEqual((parsed, rebuilt, made), ([], [], []))
                    self.assertEqual((octets.hex(), built.data.hex()), (data.hex(), data.hex()))
                    self.assertEqual(proto.info.seg_left, count + 1)

    def test_scapy_reads_an_odd_hdr_ext_len_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # n is 1: Scapy 2.8.0 reads 8 * Hdr Ext Len octets as whole addresses, whatever the RPL rules,
        # and leaves the last eight to the next layer (#3405)
        route = rpl(2, 1, 8, 8)
        data = route + TCP
        for value in (None, 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual(octets.hex(), data.hex())
                if value is None:
                    self.assertEqual((parsed, rebuilt), ([warning(3, 2, 1)], [warning(3, 2, 1)]))
                    continue
                built, made = construct(route)
                self.assertEqual((parsed, rebuilt, made, built.data.hex()), ([], [], [], data.hex()))
                self.assertEqual((proto.length, proto.payload.data.hex()), (8, (route[8:] + TCP).hex()))

    def test_another_routing_type_is_not_checked(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for type_ in (4, 5, 253):
            data = bytes([6, 2, type_, 255]) + bytes(20) + TCP
            with self.subTest(type=type_):
                _, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))


if __name__ == '__main__':
    unittest.main()
