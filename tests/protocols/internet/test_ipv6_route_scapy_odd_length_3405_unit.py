# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy`` an IPv6 Routing Header of odd Hdr Ext Len reads as Scapy 2.8.0's (GitHub issue #3405).

Scapy 2.8.0 reads every routing type but the Segment Routing Header as ``IPv6ExtHdrRouting``
(``scapy/layers/inet6.py``), whose ``IP6ListField.getfield`` reads ``8 * len`` octets as whole
16-octet addresses and leaves the eight past them to the next layer. So a Type 2, RPL or
unregistered header of an odd Hdr Ext Len reads and builds silently and byte-exactly, as a
Source Route header does (#3380), its routing type reading the octets before those eight: a
Type 2 header of Hdr Ext Len 1 holds no home address, and an RPL header loses its Pad octets
first, its addresses keeping the offsets Hdr Ext Len gives them. ``IPv6ExtHdrSegmentRouting``
reads a Segment Routing Header by its own fields, which end with its Hdr Ext Len while Last
Entry's addresses fit in it, so it is as unset. Every case builds its own octets, so this is
the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: Whether Scapy is installed, for the tests checking it itself.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: A home address.
HOME = bytes.fromhex('20010db8000000000000000000000009')


def routing(type_: int, hdr_ext_len: int, word: bytes = bytes(4), seg_left: int = 0) -> bytes:
    """A Routing header of ``type_``, next header TCP, its octets after the first word counting up."""
    return bytes([6, hdr_ext_len, type_, seg_left]) + word + bytes(i % 256 for i in range(1, 8 * hdr_ext_len + 1))


def type2(hdr_ext_len: int) -> bytes:
    """A Type 2 Routing header of ``hdr_ext_len``, its home address, cut by it or then padding."""
    return bytes([6, hdr_ext_len, 2, 1]) + bytes(4) + (HOME + b'\xab' * (8 * hdr_ext_len))[:8 * hdr_ext_len]


def rpl(hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int = 0) -> bytes:
    """An RPL Source Route header, Segments Left 1."""
    return routing(3, hdr_ext_len, bytes([(cmpr_i << 4) | cmpr_e, pad << 4, 0, 0]), seg_left=1)


#: Headers of an odd Hdr Ext Len that ``IPv6ExtHdrRouting`` reads, by case.
ROUTES = {
    'Type 2, Hdr Ext Len 1': type2(1),
    'Type 2, Hdr Ext Len 3': type2(3),
    'Type 2, Hdr Ext Len 5': type2(5),
    'RPL, Hdr Ext Len 1, CmprI 15, CmprE 15': rpl(1, 15, 15),
    'RPL, Hdr Ext Len 1, CmprI 8, CmprE 8, Pad 8': rpl(1, 8, 8, 8),
    'RPL, Hdr Ext Len 3, CmprI 8, CmprE 8, Pad 4': rpl(3, 8, 8, 4),
    'RPL, Hdr Ext Len 5, CmprI 4, CmprE 4, Pad 12': rpl(5, 4, 4, 12),
    'Type 1, Hdr Ext Len 1': routing(1, 1),
    'Type 5, Hdr Ext Len 3': routing(5, 3),
    'Type 253, Hdr Ext Len 255': routing(253, 255),
}

#: The PadN TLV of RFC 8754 section 2.1.1, eight octets.
PADN = bytes([4, 6]) + bytes(6)


def srh(hdr_ext_len: int, last_entry: int, body: bytes) -> bytes:
    """A Segment Routing Header, next header TCP, Segments Left 0."""
    return bytes([6, hdr_ext_len, 4, 0, last_entry, 0, 0, 0]) + body


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect what the block warns of."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        messages = []  # type: list[str]
        yield messages
    messages.extend(str(item.message) for item in caught)


def read(cls: 'Any', data: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``data`` as ``cls`` and rebuild it, each with what it warned of."""
    with reported() as parsed:
        proto = cls(data)
    with reported() as rebuilt:
        octets = cls.from_data(proto.info).data
    return proto, parsed, octets, rebuilt


def construct(route: bytes) -> 'tuple[Any, list[str]]':
    """Construct ``route`` from its fields and octets, with what it warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with reported() as made:
        built = IPv6_Route.from_fields(next=6, type=route[2], seg_left=route[3], data=route[4:], payload=TCP)
    return built, made


class ScapyOddHdrExtLenTests(unittest.TestCase):
    """Under Scapy, an odd Hdr Ext Len leaves the header's last eight octets to the next layer."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_parse_hands_the_last_eight_octets_on(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in ROUTES.items():
            data = route + TCP
            with self.subTest(case=label), mimic('scapy'):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                self.assertEqual((proto.length, proto.info.length), (len(route) - 8, len(route)))
                self.assertEqual(proto.payload.data.hex(), (route[-8:] + TCP).hex())
                with reported():
                    self.assertEqual(IPv6_Route.from_data(proto.info).info, proto.info)

    def test_under_ipv6_it_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, route in ROUTES.items():
            data = wire.ipv6(route + TCP, nxt=43)
            with self.subTest(case=label), mimic('scapy'):
                with self.assertNoLogs('pcapkit', level='ERROR'):
                    proto, parsed, octets, rebuilt = read(IPv6, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                layer, = (ext for _, ext in proto.extension_headers.items(multi=True))
                self.assertEqual((layer.length, str(proto.protochain)), (len(route) - 8, 'IPv6:IPv6-Route:TCP'))

    def test_a_construction_builds_it_whole_and_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for label, route in ROUTES.items():
            with self.subTest(case=label, data='octets'), mimic('scapy'):
                built, made = construct(route)
                self.assertEqual((made, built.data.hex()), ([], (route + TCP).hex()))
                self.assertEqual((built.length, built.payload.data.hex()), (len(route), TCP.hex()))
        # Hdr Ext Len 3 and 1, given as fields: unset, Type 2's is refused and RPL's built silently
        cases = (
            {'type': 2, 'seg_left': 1, 'data': {'ip': HOME, 'padding': b'\xab' * 8}},
            {'type': 3, 'dst': '2001:db8::1', 'data': {'ip': ['2001:db8::2']}},
        )
        for kwargs in cases:
            with self.subTest(type=kwargs['type'], data='fields'), mimic('scapy'), reported() as made:
                built = IPv6_Route.from_fields(next=6, payload=TCP, **kwargs)
            self.assertEqual((made, built.data[1] % 2, built.length), ([], 1, len(built.data) - len(TCP)))
        with self.assertRaisesRegex(ProtocolError, 'Hdr Ext Len 3, not 2$'), reported():
            IPv6_Route.from_fields(next=6, payload=TCP, **cases[0])  # type: ignore[arg-type]

    def test_type_2_of_hdr_ext_len_1_holds_no_home_address(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        data = type2(1) + TCP
        for value, length in ((None, 16), ('scapy', 8)):
            with self.subTest(mimic=value), mimic(value):
                proto, _, octets, _ = read(IPv6_Route, data)
                self.assertEqual((proto.length, octets.hex()), (length, data.hex()))
                # unset, the eight octets Hdr Ext Len 1 holds of it; under Scapy, none
                self.assertEqual(proto.info.ip, IPv6Address(HOME[:length - 8] + bytes(24 - length)))
                self.assertNotIn('padding', proto.info)

    def test_rpl_loses_its_pad_octets_first(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in ROUTES.items():
            if route[2] != 3:
                continue
            data = route + TCP
            pad = route[5] >> 4
            with self.subTest(case=label):
                with mimic(None), reported():
                    unset = IPv6_Route(data).info
                with mimic('scapy'):
                    ours = IPv6_Route(data).info
                # the addresses at the offsets Hdr Ext Len gives them, as unset, short of the last eight
                # octets, which take Pad's first
                held = route[8:-8]
                self.assertEqual(b''.join(ours.ip), held[:len(held) - max(pad - 8, 0)])
                self.assertEqual(ours.ip, unset.ip[:len(ours.ip)])
                self.assertEqual((ours.pad, ours.padding), (pad, unset.padding[:max(pad - 8, 0)]))

    def test_an_edited_pad_is_zero_filled_but_under_scapy(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # Hdr Ext Len 3, Pad 4, no next header: a rebuild of its parse edited to a larger Pad zero-fills
        # the Pad octets, as a construction does, but under Scapy writes those the parse held, none
        data = bytes([59, 3, 3, 5, 0xcc, 0x40, 0, 0]) + bytes(range(1, 21)) + bytes(4)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for pad in (8, 12):
                word = data[:5] + bytes([pad << 4]) + data[6:8]
                expected = word + data[8:] if value == 'scapy' else word + data[8:28] + bytes(pad)
                with self.subTest(mimic=value, pad=pad), mimic(value), reported():
                    info = IPv6_Route(data).info
                    edited = type(info).from_dict({**info, 'pad': pad})
                    self.assertEqual(IPv6_Route.from_data(edited).data.hex(), expected.hex())

    def test_a_type_registered_with_its_own_reader_reads_it_too(self) -> None:
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.protocols.internet.ipv6_route.data import UnknownType
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.internet.ipv6_route.schema import UnknownType as Schema_UnknownType

        def parse(schema: 'Any', *, header: 'Any') -> 'Any':
            return UnknownType(next=header.next, length=8 + 8 * header.length, type=header.type,
                               seg_left=header.seg_left, data=schema.data)

        def make(type_: 'Any', route: 'Any' = None, **kwargs: 'Any') -> 'Any':
            return Schema_UnknownType(data=route.data)

        route = routing(251, 1)
        data = route + TCP
        with mock.patch.dict(IPv6_Route.__dict__['__routing__'], {Routing.get(251): (parse, make)}), mimic('scapy'):
            proto, parsed, octets, rebuilt = read(IPv6_Route, data)
        self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
        self.assertEqual((proto.length, proto.info.data), (8, route[4:8]))

    def test_a_segment_routing_header_is_as_unset(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        route = srh(3, 0, HOME + PADN)
        data = route + TCP
        for value in (None, 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                proto, parsed, octets, rebuilt = read(IPv6_Route, data)
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], data.hex()))
                self.assertEqual((proto.length, proto.payload.data.hex()), (32, TCP.hex()))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads each case as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    def dissect(self, route: bytes) -> 'tuple[Any, Any]':
        """Scapy's Routing header layer and this one's, under IPv6 and the mimic."""
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6

        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        packet = wire.ipv6(route + TCP, nxt=43)
        with mimic('scapy'), reported():
            ours, = (ext for _, ext in IPv6(packet).extension_headers.items(multi=True))
        return Scapy_IPv6(packet).payload, ours

    def test_ipv6_ext_hdr_routing(self) -> None:
        from ipaddress import IPv6Address

        from scapy.layers.inet6 import IPv6ExtHdrRouting

        for label, route in ROUTES.items():
            with self.subTest(case=label):
                theirs, ours = self.dissect(route)
                self.assertIsInstance(theirs, IPv6ExtHdrRouting)
                self.assertEqual(len(theirs) - len(theirs.payload), ours.length)
                self.assertEqual(bytes(theirs.payload).hex(), (route[ours.length:] + TCP).hex())
                if route[2] == 2:
                    # Scapy's addresses are the home address, if held, then the padding's
                    held = (ours.info.ip.packed if route[1] > 1 else b'') + ours.info.get('padding', b'')
                    self.assertEqual(theirs.addresses, [str(IPv6Address(held[index:index + 16]))
                                                        for index in range(0, len(held), 16)])

    def test_a_segment_routing_header_while_last_entry_fits(self) -> None:
        from scapy.layers.inet6 import IPv6ExtHdrSegmentRouting

        for route in (srh(3, 0, HOME + PADN), srh(5, 1, HOME + HOME + PADN), srh(2, 0, HOME)):
            with self.subTest(route=route.hex()):
                theirs, ours = self.dissect(route)
                self.assertIsInstance(theirs, IPv6ExtHdrSegmentRouting)
                self.assertEqual((len(theirs) - len(theirs.payload), ours.length), (len(route), len(route)))

    def test_a_segment_routing_header_past_last_entry_departs(self) -> None:
        from scapy.layers.inet6 import IPv6ExtHdrSegmentRouting

        # Scapy reads Last Entry's addresses past Hdr Ext Len, as the Mimic Mode table has it
        for route in (srh(1, 0, HOME[:8]), srh(3, 1, HOME + HOME[:8])):
            with self.subTest(route=route.hex()):
                theirs, ours = self.dissect(route)
                self.assertIsInstance(theirs, IPv6ExtHdrSegmentRouting)
                self.assertEqual(len(theirs.addresses), route[4] + 1)
                self.assertGreater(len(theirs) - len(theirs.payload), ours.length)
                self.assertEqual(ours.length, len(route))


if __name__ == '__main__':
    unittest.main()
