# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy`` a cut IPv6 Routing Header of odd Hdr Ext Len reads where Scapy reads it (GitHub issue #3398).

Scapy 2.8.0 reads every routing type but the Segment Routing Header as ``IPv6ExtHdrRouting``
(``scapy/layers/inet6.py``), whose ``IP6ListField.getfield`` reads the whole 16-octet addresses
of the ``8 * len`` octets the capture holds and hands the rest to the next layer. So a header the
capture cuts past its first eight octets reads silently, ``length`` ending with the whole
addresses held, and rebuilds byte-exactly. Short of those eight octets the fixed fields of
``IPv6ExtHdrRouting`` and ``IPv6ExtHdrSegmentRouting`` fail, so such a cut is refused whatever
the routing type. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import importlib.util
import re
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


def type2(hdr_ext_len: int, home: bytes = HOME) -> bytes:
    """A Type 2 Routing header of ``hdr_ext_len``, its home address, cut by it or then padding."""
    return bytes([6, hdr_ext_len, 2, 1]) + bytes(4) + (home + b'\xab' * (8 * hdr_ext_len))[:8 * hdr_ext_len]


def rpl(hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int = 0) -> bytes:
    """An RPL Source Route header, Segments Left 1."""
    return routing(3, hdr_ext_len, bytes([(cmpr_i << 4) | cmpr_e, pad << 4, 0, 0]), seg_left=1)


#: Headers of an odd Hdr Ext Len that ``IPv6ExtHdrRouting`` reads, by case.
ROUTES = {
    **{f'Type 0, Hdr Ext Len {n}': routing(0, n) for n in (1, 3, 5)},
    **{f'Type 2, Hdr Ext Len {n}': type2(n) for n in (1, 3, 5)},
    **{f'Type 253, Hdr Ext Len {n}': routing(253, n) for n in (1, 3, 5)},
    'RPL, Hdr Ext Len 1, CmprI 15, CmprE 15': rpl(1, 15, 15),
    'RPL, Hdr Ext Len 3, CmprI 8, CmprE 8': rpl(3, 8, 8),
    'RPL, Hdr Ext Len 3, CmprI 12, CmprE 12, Pad 4': rpl(3, 12, 12, 4),
    'RPL, Hdr Ext Len 5, CmprI 8, CmprE 8, Pad 8': rpl(5, 8, 8, 8),
    'RPL, Hdr Ext Len 5, CmprI 4, CmprE 4, Pad 12': rpl(5, 4, 4, 12),
    'Type 5, Hdr Ext Len 3': routing(5, 3),
}
#: An odd Segment Routing Header, which Scapy reads as ``IPv6ExtHdrSegmentRouting``.
SRH = routing(4, 3)


def held(cut: int) -> int:
    """The octets Scapy reads as the header of one the capture cuts at ``cut``: the first eight and the
    whole addresses after them."""
    return 8 + (cut - 8) // 16 * 16


def odd(type_: int, hdr_ext_len: int) -> str:
    """What an odd Hdr Ext Len is refused or warned of under Scapy."""
    return f'IPv6-Route: [TypeNo {type_}] invalid format: Hdr Ext Len {hdr_ext_len} is odd'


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


def read(cls: 'Any', data: bytes) -> 'tuple[Any, list[str], Any, list[str]]':
    """Parse ``data`` as ``cls`` and rebuild it, each with what it warned of."""
    with reported() as parsed:
        proto = cls(data)
    with reported() as rebuilt:
        again = cls.from_data(proto.info)
    return proto, parsed, again, rebuilt


def cuts(route: bytes) -> 'Iterator[int]':
    """Every cut past the first eight octets and before the last eight, where Scapy 2.7.0 refused."""
    return iter(range(8, len(route) - 8))


class ScapyCutHdrExtLenTests(unittest.TestCase):
    """Under Scapy, a cut odd header reads the whole addresses held and hands the rest on."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_cut_reads_the_whole_addresses_held(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for label, route in ROUTES.items():
            for cut in cuts(route):
                data = route[:cut]
                with self.subTest(case=label, cut=cut), mimic('scapy'):
                    proto, parsed, again, rebuilt = read(IPv6_Route, data)
                    self.assertEqual((parsed, rebuilt), ([], []))
                    self.assertEqual((proto.length, proto.info.length), (held(cut), len(route)))
                    self.assertEqual(proto.payload.data.hex(), route[held(cut):cut].hex())
                    self.assertEqual((again.data.hex(), again.length), (data.hex(), proto.length))
                    self.assertEqual(again.info, proto.info)
                    with reported():
                        self.assertEqual(IPv6_Route.from_data(proto.info.to_dict()).data.hex(), data.hex())

    def test_under_ipv6_it_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for label, route in ROUTES.items():
            for cut in cuts(route):
                data = wire.ipv6(route + TCP, nxt=43)[:40 + cut]
                with self.subTest(case=label, cut=cut), mimic('scapy'):
                    with self.assertNoLogs('pcapkit', level='ERROR'):
                        proto, parsed, again, rebuilt = read(IPv6, data)
                    self.assertEqual((parsed, rebuilt, again.data.hex()), ([], [], data.hex()))
                    layer, = (ext for _, ext in proto.extension_headers.items(multi=True))
                    self.assertEqual(layer.length, held(cut))
                    self.assertEqual(proto.payload.data.hex(), route[held(cut):cut].hex())

    def test_another_value_reads_it_as_cut(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # the control: the header Hdr Ext Len declares, its cut the short read's
        for label, route in ROUTES.items():
            if route[1] < 3:
                continue
            cut = len(route) - 12
            for value in (None, 'wireshark', 'dpkt'):
                with self.subTest(case=label, mimic=value), mimic(value), reported():
                    proto = IPv6_Route(route[:cut])
                    self.assertEqual((proto.length, proto.info.get('__short_read__')[0]), (len(route), 'data'))

    def test_rpl_loses_all_its_pad_octets(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        route = ROUTES['RPL, Hdr Ext Len 5, CmprI 4, CmprE 4, Pad 12']
        for cut in cuts(route):
            with self.subTest(cut=cut), mimic('scapy'):
                info = IPv6_Route(route[:cut]).info
                # the addresses at the offsets Hdr Ext Len gives them, up to the octets held
                octets = b''.join(item if isinstance(item, bytes) else item.packed[4:] for item in info.ip)
                self.assertEqual((info.pad, info.padding, octets.hex()), (12, b'', route[8:held(cut)].hex()))

    def test_a_home_address_not_held_is_not_built(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        # the cut ends before the home address or after it, which is the unspecified address in the second
        for home in (HOME, bytes(16)):
            route = type2(5, home)
            for cut in (8, 23, 24, 39):
                data = route[:cut]
                with self.subTest(home=home.hex(), cut=cut), mimic('scapy'):
                    proto, parsed, again, rebuilt = read(IPv6_Route, data)
                    self.assertEqual((parsed, rebuilt, again.data.hex()), ([], [], data.hex()))
                    self.assertEqual(proto.info.ip, IPv6Address(home if cut >= 24 else bytes(16)))
                    self.assertEqual(again.info, proto.info)

    def test_a_cut_before_eight_octets_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # a Segment Routing Header too, and a Routing Type the cut leaves reads as 0
        for label, route in {**ROUTES, 'SRH, Hdr Ext Len 3': SRH}.items():
            for cut in range(2, 8):
                message = odd(route[2] if cut > 2 else 0, route[1])
                with self.subTest(case=label, cut=cut), mimic('scapy'):
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'), reported():
                        IPv6_Route(route[:cut])
                    with reported() as parsed:
                        proto = IPv6(wire.ipv6(route + TCP, nxt=43)[:40 + cut])
                    self.assertEqual((str(proto.protochain), parsed), ('IPv6:IPv6_Route', []))

    def test_a_segment_routing_header_past_eight_octets_is_as_unset(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for cut in range(8, len(SRH)):
            with self.subTest(cut=cut):
                with mimic(None), reported():
                    unset = IPv6_Route(SRH[:cut])
                with mimic('scapy'), reported() as parsed:
                    ours = IPv6_Route(SRH[:cut])
                self.assertEqual((parsed, ours.length, ours.info), ([], unset.length, unset.info))

    def test_the_tail_helper(self) -> None:
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.protocols.internet.ipv6_route.schema import ipv6_route_scapy_tail

        # Hdr Ext Len 3, a 32-octet header: past the whole addresses held, else the last eight
        expected = {None: 8, 0: 8, 7: 8, 8: 24, 23: 24, 24: 8, 31: 8, 32: 8, 99: 8}
        with mimic('scapy'):
            self.assertEqual({held: ipv6_route_scapy_tail(3, Routing.Source_Route, held=held)
                              for held in expected}, expected)
            self.assertEqual(ipv6_route_scapy_tail(5, 253, held=30), 24)
            self.assertEqual(ipv6_route_scapy_tail(3, Routing.Segment_Routing_Header, held=8), 0)
            self.assertEqual(ipv6_route_scapy_tail(2, Routing.Source_Route, held=8), 0)
        for value in (None, 'wireshark', 'dpkt'):
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(ipv6_route_scapy_tail(3, Routing.Source_Route, held=8), 0)


class PseudoHeaderTests(unittest.TestCase):
    """A Type 2 home address a cut leaves out gives the IP pseudo-header no final destination."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_cut_home_address_is_to_be_given(self) -> None:
        from ipaddress import IPv6Address

        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        # Hdr Ext Len 3, Segments Left 1, no next header; under Scapy, a cut at 24 holds the home address
        route = bytes([59, 3, 2, 1]) + bytes(4) + HOME + bytes(8)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for cut in (8, 12, 20, 24):
                with self.subTest(mimic=value, cut=cut), mimic(value):
                    with reported():
                        ip = IPv6(wire.ipv6(route, nxt=43)[:40 + cut])
                    if value == 'scapy' and cut == 24:
                        self.assertEqual(IP_Pseudo.from_fields(ip=ip).dst, IPv6Address(HOME))
                        continue
                    with self.assertRaisesRegex(ProtocolError, '^IP_Pseudo: Routing header of IPv6 not parsed; '
                                                               'give dst$'):
                        IP_Pseudo.from_fields(ip=ip)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads or refuses each cut as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        reimport_once_per_class(self)
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_under_ipv6(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import IPv6ExtHdrRouting
        from scapy.packet import raw

        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # a cut of one or two octets fails Scapy's IPv6 itself, which is not this site
        for label, route in ROUTES.items():
            for cut in range(3, len(route) + 1):
                packet = wire.ipv6(route + TCP, nxt=43)[:40 + cut]
                with self.subTest(case=label, cut=cut):
                    theirs = Scapy_IPv6(packet).payload
                    with mimic('scapy'), reported():
                        ours = IPv6(packet)
                    if not isinstance(theirs, IPv6ExtHdrRouting):
                        self.assertEqual(str(ours.protochain), 'IPv6:IPv6_Route')
                        continue
                    layer, = (ext for _, ext in ours.extension_headers.items(multi=True))
                    self.assertEqual(layer.length, len(raw(theirs)) - len(raw(theirs.payload)))
                    self.assertEqual(ours.payload.data.hex(), raw(theirs.payload).hex())

    def test_on_its_own(self) -> None:
        import struct

        from scapy.layers.inet6 import IPv6ExtHdrRouting, IPv6ExtHdrSegmentRouting
        from scapy.packet import raw

        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # from the second octet, as the first holds no Hdr Ext Len to be odd
        for label, route in {**ROUTES, 'SRH, Hdr Ext Len 3': SRH}.items():
            cls = IPv6ExtHdrSegmentRouting if route is SRH else IPv6ExtHdrRouting
            for cut in range(2, 8 if route is SRH else len(route) + 1):
                with self.subTest(case=label, cut=cut):
                    try:
                        theirs = cls(route[:cut])
                    except struct.error:
                        with mimic('scapy'), reported(), self.assertRaises(ProtocolError):
                            IPv6_Route(route[:cut])
                        continue
                    with mimic('scapy'), reported():
                        ours = IPv6_Route(route[:cut])
                    self.assertEqual(ours.length, len(raw(theirs)) - len(raw(theirs.payload)))


if __name__ == '__main__':
    unittest.main()
