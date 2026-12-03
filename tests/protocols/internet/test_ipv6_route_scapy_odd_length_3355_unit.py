# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy`` an IPv6-Route header of an odd Hdr Ext Len is refused (GitHub issue #3355).

Scapy 2.7.0 reads every routing type but the Segment Routing Header through
``IPv6ExtHdrRouting`` (``scapy/layers/inet6.py``), whose ``IP6ListField`` takes
``8 * len`` octets as 16-octet addresses: an odd ``len`` raises in ``inet_ntop`` on the
last eight, and IPv6 keeps a ``Raw`` payload. It was refused only where an RPL or Type
2 rule broke too, so an RPL header of a whole address count, or one of a type with no
reader, read silently. A parse and a construction are refused, and a rebuild warns once
and gives the octets back. Unset, ``wireshark`` and ``dpkt`` follow the routing type's own rules,
and a Type 0 header's is refused under each, as the Mimic Mode table has it. Every case
builds its own octets, so this is the unit tier.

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
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: A home address.
HOME = bytes.fromhex('20010db8000000000000000000000009')


def routing(type_: int, hdr_ext_len: int) -> bytes:
    """A Routing header of ``type_``, next header TCP, Segments Left 0, its data counting up."""
    return bytes([6, hdr_ext_len, type_, 0]) + bytes(4) + bytes(range(1, 8 * hdr_ext_len + 1))


def type2(hdr_ext_len: int) -> bytes:
    """A Type 2 Routing header of ``hdr_ext_len``, next header TCP, its home address then padding."""
    return bytes([6, hdr_ext_len, 2, 1]) + bytes(4) + HOME + b'\xab' * (8 * hdr_ext_len - 16)


def rpl(hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int = 0, seg_left: int = 0) -> bytes:
    """An RPL Source Route header, next header TCP, its octets after the first word counting up."""
    return (bytes([6, hdr_ext_len, 3, seg_left, (cmpr_i << 4) | cmpr_e, pad << 4, 0, 0])
            + bytes(range(1, 8 * hdr_ext_len + 1)))


#: Headers of an odd Hdr Ext Len breaking no rule of their own but Type 2's, by case.
ODD = {
    'Type 2, Hdr Ext Len 3': type2(3),
    # n is 8 and 3, as RFC 6554 section 4.2 counts it
    'RPL, Hdr Ext Len 1, CmprI 15, CmprE 15': rpl(1, 15, 15),
    'RPL, Hdr Ext Len 3, CmprI 8, CmprE 8': rpl(3, 8, 8),
    'Type 1, Hdr Ext Len 1': routing(1, 1),
    'Type 5, Hdr Ext Len 3': routing(5, 3),
    'Type 253, Hdr Ext Len 1': routing(253, 1),
    'Type 255, Hdr Ext Len 3': routing(255, 3),
}
#: The same headers, of an even Hdr Ext Len.
EVEN = {
    'Type 2, Hdr Ext Len 2': type2(2),
    'RPL, Hdr Ext Len 2, CmprI 15, CmprE 15': rpl(2, 15, 15),
    'RPL, Hdr Ext Len 4, CmprI 8, CmprE 8': rpl(4, 8, 8),
    'Type 1, Hdr Ext Len 0': routing(1, 0),
    'Type 5, Hdr Ext Len 2': routing(5, 2),
    'Type 253, Hdr Ext Len 4': routing(253, 4),
}
#: An odd Segment Routing Header, which Scapy reads as ``IPv6ExtHdrSegmentRouting``.
SRH = routing(4, 3)


def odd(type_: int, hdr_ext_len: int) -> str:
    """What an odd Hdr Ext Len is refused or warned of under Scapy."""
    return f'IPv6-Route: [TypeNo {type_}] invalid format: Hdr Ext Len {hdr_ext_len} is odd'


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


def rebuild(data: bytes) -> 'tuple[bytes, list[str]]':
    """Parse ``data`` unset, then rebuild it under Scapy, with what the rebuild warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        info = IPv6_Route(data).info
    with mimic('scapy'), warnings.catch_warnings(record=True) as rebuilt:
        warnings.simplefilter('always')
        octets = IPv6_Route.from_data(info).data
    return octets, [str(item.message) for item in rebuilt]


class ScapyOddHdrExtLenTests(unittest.TestCase):
    """Under Scapy, an odd Hdr Ext Len is refused for every routing type but the SRH."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for label, route in ODD.items():
            with self.subTest(case=label), mimic('scapy'):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(route[2], route[1]))}$'):
                    IPv6_Route(route + TCP)

    def test_under_ipv6_the_layer_is_kept_raw(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, route in ODD.items():
            data = wire.ipv6(route + TCP, nxt=43)
            with self.subTest(case=label), mimic('scapy'):
                proto, parsed, octets, _ = read(IPv6, data)
                self.assertEqual((str(proto.protochain), parsed), ('IPv6:IPv6_Route', []))
                self.assertEqual(octets.hex(), data.hex())

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for label, route in ODD.items():
            with self.subTest(case=label, data='octets'), mimic('scapy'):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(route[2], route[1]))}$'):
                    construct(route)
        # a compressed RPL header made from one address is 16 octets, Hdr Ext Len 1, built silently unset
        kwargs = {'next': 6, 'type': 3, 'dst': '2001:db8::1', 'data': {'ip': ['2001:db8::2']}, 'payload': TCP}
        with warnings.catch_warnings(record=True) as made:
            warnings.simplefilter('always')
            self.assertEqual(IPv6_Route.from_fields(**kwargs).info.length, 16)
        self.assertEqual(made, [])
        with self.subTest(data='fields'), mimic('scapy'):
            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(3, 1))}$'):
                IPv6_Route.from_fields(**kwargs)

    def test_a_rebuild_warns_once_and_round_trips(self) -> None:
        for label, route in ODD.items():
            data = route + TCP
            with self.subTest(case=label):
                octets, rebuilt = rebuild(data)
                self.assertEqual((octets.hex(), rebuilt), (data.hex(), [odd(route[2], route[1])]))

    def test_it_is_refused_whatever_the_rpl_rules_say(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # by case: a count not whole, a Pad with CmprI and CmprE both 0, a Segments Left above n,
        # each reported alone, as Scapy checks none of the RPL rules
        for route in (rpl(5, 4, 4), rpl(3, 0, 0, 8), rpl(1, 8, 8, seg_left=2)):
            data = route + TCP
            with self.subTest(route=route.hex()):
                with mimic('scapy'), self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(3, route[1]))}$'):
                    IPv6_Route(data)
                octets, rebuilt = rebuild(data)
                self.assertEqual((octets.hex(), rebuilt), (data.hex(), [odd(3, route[1])]))

    def test_a_type_registered_with_its_own_reader_is_refused_too(self) -> None:
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.protocols.internet.ipv6_route.data import UnknownType
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.internet.ipv6_route.schema import UnknownType as Schema_UnknownType
        from pcapkit.utilities.exceptions import ProtocolError

        def parse(schema: 'Any', *, header: 'Any') -> 'Any':
            return UnknownType(next=header.next, length=8 + 8 * header.length, type=header.type,
                               seg_left=header.seg_left, data=schema.data)

        def make(type_: 'Any', route: 'Any' = None, **kwargs: 'Any') -> 'Any':
            return Schema_UnknownType(data=route.data)

        route = routing(251, 1)
        data = route + TCP
        with mock.patch.dict(IPv6_Route.__dict__['__routing__'], {Routing.get(251): (parse, make)}):
            _, parsed, octets, rebuilt = read(IPv6_Route, data)
            self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
            with mimic('scapy'), self.assertRaisesRegex(ProtocolError, f'^{re.escape(odd(251, 1))}$'):
                IPv6_Route(data)
            self.assertEqual(rebuild(data), (data, [odd(251, 1)]))

    def test_an_even_one_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in EVEN.items():
            data = route + TCP
            with self.subTest(case=label), mimic('scapy'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                built, made = construct(route)
                self.assertEqual((parsed, rebuilt, made), ([], [], []))
                self.assertEqual((octets.hex(), built.data.hex()), (data.hex(), data.hex()))
                self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')

    def test_a_segment_routing_header_is_not_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        data = SRH + TCP
        with mimic('scapy'):
            proto, parsed, octets, rebuilt = read(IPv6_Route, data)
            built, made = construct(SRH)
        self.assertEqual((parsed, rebuilt, made), ([], [], []))
        self.assertEqual((octets.hex(), built.data.hex()), (data.hex(), data.hex()))
        self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')

    def test_another_value_follows_the_type_rules(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in ODD.items():
            if route[2] == 2:
                continue
            data = route + TCP
            for value in (None, 'wireshark', 'dpkt'):
                with self.subTest(case=label, mimic=value), mimic(value):
                    proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                    built, made = construct(route)
                    self.assertEqual((parsed, rebuilt, made), ([], [], []))
                    self.assertEqual((octets.hex(), built.data.hex()), (data.hex(), data.hex()))
                    self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')

    def test_a_source_route_header_is_refused_under_each_value(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # its addresses are 16 octets each, so an odd one leaves part of one (#3238)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaisesRegex(ProtocolError, 'not a whole number of 16-octet entries'):
                    IPv6_Route(routing(0, 3) + TCP)


if __name__ == '__main__':
    unittest.main()
