# -*- coding: utf-8 -*-
"""An IPv6 extension header rebuilt from a mapping without its length computes it (GitHub issue #4078).

``IPv6_Route.from_data`` given a parse's ``to_dict()`` without ``length`` raised
:exc:`AttributeError`: the rebuild passed the length through as ``Hdr Ext Len`` unchecked,
as #1457 keeps a cut capture's, and the Type 2 and RPL builders read it the same way. Without
one, each routing type rebuilds to the octets ``make`` builds from the same fields; with one,
a cut capture's included, the rebuild is unchanged. An RPL header without one writes each address
at the width it was read at, or is refused where its octets place ``Addresses[n]`` in no one way.
A Segment Routing Header without its ``Last Entry``, and an option of HOPOPT, IPv6-Opts, MH, IPv4
or ICMPv6 Neighbor Discovery or an SRH TLV without its own ``length``, rebuild the same way, as do
AH and a cut IPv4 capture's options, less the EOOLs past its area. Every case builds its own
octets, so this is the unit tier.

"""
from __future__ import annotations

import ipaddress
import unittest
import warnings
from typing import TYPE_CHECKING

from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one rule of the IPv6 extension headers, case by case.
__tier__ = 'LATEST'

#: No Next Header.
NEXT = 59
#: Addresses: the first two share fifteen octets, the third three, with :data:`DST`.
ADDR = ipaddress.IPv6Address('2001:db8::1')
ADDR2 = ipaddress.IPv6Address('2001:db9::2')
DST = ipaddress.IPv6Address('2001:db8::ff')

#: Each routing type: the header, the fields ``make`` builds it from, and whether it is parsed behind
#: IPv6 to :data:`DST`, whose prefix an RPL address elides.
ROUTES = {
    'Source Route': (bytes([NEXT, 2, 0, 1]) + bytes(4) + ADDR.packed,
                     {'type': 0, 'seg_left': 1, 'data': {'ip': [ADDR]}}, False),
    'Type 2': (bytes([NEXT, 2, 2, 1]) + bytes(4) + ADDR.packed,
               {'type': 2, 'seg_left': 1, 'data': {'ip': ADDR}}, False),
    # CmprI 15, CmprE 3 and Pad 2, so Addresses[n] is the one compressed by CmprE.
    'RPL': (bytes([NEXT, 2, 3, 2, 0xF3, 0x20, 0, 0]) + ADDR.packed[15:] + ADDR2.packed[3:] + bytes(2),
            {'type': 3, 'seg_left': 2, 'dst': DST, 'data': {'ip': [ADDR, ADDR2]}}, True),
    'SRH': (bytes([NEXT, 4, 4, 1, 1, 0, 0, 0]) + ADDR2.packed + ADDR.packed,
            {'type': 4, 'seg_left': 1, 'data': {'segments': [ADDR2, ADDR]}}, False),
    'CRH-16': (bytes([NEXT, 0, 5, 1, 0, 1, 0, 2]),
               {'type': 5, 'seg_left': 1, 'data': {'sids': [1, 2]}}, False),
    'CRH-32': (bytes([NEXT, 0, 6, 1, 0, 0, 0, 1]),
               {'type': 6, 'seg_left': 1, 'data': {'sids': [1]}}, False),
    'unknown': (bytes([NEXT, 0, 253, 0]) + bytes(4),
                {'type': 253, 'seg_left': 0, 'data': bytes(4)}, False),
}
#: An RPL header to :data:`DST` of CmprI 15, CmprE 3 and Pad 2, as ``make`` builds it.
RPL = bytes.fromhex('3b020302f320000001b90000000000000000000000020000')
#: RPL headers whose addresses a rebuild without the length writes at the widths read: cut inside, at the end
#: of or after ``Addresses[n]``, whole, with octets past it (#3270), and parsed on its own, to no address.
RPL_ROWS = {
    'cut inside Addresses[n]': (RPL[:10], True),
    'cut after Addresses[1]': (RPL[:9], True),
    'cut after Addresses[n]': (RPL[:22], True),
    'cut inside the padding': (RPL[:23], True),
    'whole': (RPL, True),
    'leftover': (bytes.fromhex('3b020301c4200000') + ADDR.packed[4:] + bytes.fromhex('aabb0000'), True),
    'unframed': (bytes.fromhex('3b04030203300000') + ADDR.packed + ADDR2.packed[3:] + bytes(3), False),
}
#: An RPL header parsed on its own, of CmprI 0, CmprE 8 and no Pad, whose fields fit ``Addresses[n]`` as
#: either its first address or its second.
RPL_AMBIGUOUS = bytes.fromhex('3b03030208000000') + ADDR.packed + ADDR2.packed[8:]
#: RPL headers parsed on their own under Scapy, whose rebuild without the length would compute an odd Hdr Ext
#: Len, which Scapy reads short, or place ``Addresses[n]`` by Pad octets Scapy handed on: one cut inside its
#: only address, and one whole of CmprI 0, CmprE 1 and Pad 1 with eight octets past its addresses; or write as
#: zeros the Pad octets Scapy handed on: CmprI 0, CmprE 1 and Pad 9, which RFC 6554 never pads, cut at 8 and 16.
RPL_SCAPY = {
    'cut': bytes.fromhex('3b020301000000000c'),
    'whole': bytes.fromhex('3b05030101100000') + bytes(range(1, 41)),
    'Pad 9 cut at 8': bytes.fromhex('3b03030101900000'),
    'Pad 9 cut at 16': bytes.fromhex('3b03030101900000') + bytes(range(1, 9)),
}
#: RPL headers of CmprI 0, CmprE 1 and Pad 1 cut where Scapy reads every octet held, at its eight fixed octets
#: or a whole address past them, whose rebuild without the length, of an odd Hdr Ext Len, gives them back; and
#: one of CmprE 9 and Pad 9, of an even Hdr Ext Len, cut inside its only address.
RPL_SCAPY_HELD = (bytes.fromhex('3b02030101100000'), bytes.fromhex('3b04030101100000') + bytes(range(1, 17)),
                  bytes.fromhex('3b020301099000000102030405'))
#: Headers cut at 16 octets whose declared Hdr Ext Len the octets held cannot give: a Source Route and
#: an RPL header of two addresses, and a Type 2 header with eight octets of padding past its home address.
CUTS = {
    'Source Route': bytes([NEXT, 4, 0, 2]) + bytes(4) + ADDR.packed + ADDR2.packed,
    'Type 2': bytes([NEXT, 3, 2, 1]) + bytes(4) + ADDR.packed + bytes(8),
    'RPL': bytes([NEXT, 4, 3, 2]) + bytes(4) + ADDR.packed + ADDR2.packed,
}
#: A Segment Routing Header holding a PadN TLV of eight octets.
SRH_TLV = bytes([NEXT, 3, 4, 0, 0, 0, 0, 0]) + ADDR.packed + bytes([4, 6]) + bytes(6)
#: HOPOPT and IPv6-Opts headers each holding PadN, MPL with no seed ID, or ILNP.
OPTIONS = {
    'PadN': bytes([NEXT, 0, 1, 4]) + bytes(4),
    'MPL': bytes([NEXT, 0, 0x6D, 2, 0, 1, 1, 0]),
    'ILNP': bytes([NEXT, 0, 0x8B, 4, 1, 2, 3, 4]),
}
#: A Binding Refresh Request holding a PadN option of eight octets.
MH = bytes([NEXT, 1, 0, 0, 0, 0, 0, 0, 1, 6]) + bytes(6)
#: Router Solicitations holding Route Information options (RFC 4191) of no prefix and of a /48 and an option
#: of an unassigned type, and, as Scapy reads it, a Source Link-layer Address option (RFC 4861).
ND = {
    None: bytes([133, 0, 0, 0, 0, 0, 0, 0, 24, 1, 0, 0x18, 0, 0, 0, 9, 24, 2, 48, 0x08, 0, 0, 0, 9])
    + ADDR.packed[:8] + bytes([200, 1]) + bytes(6),
    'scapy': bytes([133, 0, 0, 0, 0, 0, 0, 0, 1, 1]) + bytes(range(1, 7)),
}
#: Router Solicitations cut right after an option's Type, before its Length, which parses it undecoded.
ND_CUT = {kind: bytes([133, 0, 0, 0, 0, 0, 0, 0, kind]) for kind in (1, 2, 24, 25, 31, 200)}
#: The engine and type of an option whose fields cannot give the Length 3 a capture cut right after it held:
#: Route Information of no prefix (RFC 4191), and, as Scapy reads six octets of address, Link-layer Address.
ND_HELD_REFUSED = ((None, 24), ('scapy', 1), ('scapy', 2), ('scapy', 24))
#: Router Solicitations cut inside an option whose fields give its Length 3: a Link-layer Address option, whose
#: address the Length sizes, and Route Information of a /96, and the engines that read them so.
ND_HELD = {
    'Link-layer Address': (bytes([133, 0, 0, 0, 0, 0, 0, 0, 1, 3]), (None,)),
    'Route Information': (bytes([133, 0, 0, 0, 0, 0, 0, 0, 24, 3, 96]), (None, 'scapy')),
}
#: An AH header (RFC 4302) of a 12-octet ICV, aligned for IPv4.
AH = bytes([NEXT, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]) + bytes(range(12))
#: IPv4 options areas of NOP, NOP, an option of eleven or twelve octets and EOOLs, which a capture cut at
#: 24, 28 or 32 octets ends inside.
CUT_OPTIONS = {
    'RR': bytes([1, 1, 7, 11, 4, 192, 0, 2, 9, 192, 0, 2, 10, 0, 0, 0]),
    'LSR': bytes([1, 1, 0x83, 11, 4, 192, 0, 2, 9, 192, 0, 2, 10, 0, 0, 0]),
    'SSR': bytes([1, 1, 0x89, 11, 4, 192, 0, 2, 9, 192, 0, 2, 10, 0, 0, 0]),
    'TS': bytes([1, 1, 0x44, 12, 9, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    'SEC': bytes([1, 1, 0x82, 11, 0xAB]) + bytes(11),
    'E-SEC': bytes([1, 1, 0x85, 11, 1]) + bytes([0xAA]) * 8 + bytes(3),
}
#: An IPv4 options area of a NOP and an RR option, which a capture cut at 22 octets ends inside, after the RR type.
CUT_AFTER_TYPE = bytes([1, 7, 0, 0])
#: Which options of a cut IPv4 capture its rebuild is given without ``length``: NOP and EOOL, codes 1 and 0,
#: alone, every other option, or all of them.
STRIPPED = {
    'NOP and EOOL': lambda code: code in (0, 1),
    'the six': lambda code: code not in (0, 1),
    'all': lambda code: True,
}
#: IPv4 options (RFC 791, RFC 1108), each of a length its fields give.
IPV4_OPTIONS = {
    'RR': bytes([7, 11, 8, 192, 0, 2, 9, 0, 0, 0, 0]),
    'LSR': bytes([0x83, 11, 4, 192, 0, 2, 9, 192, 0, 2, 10]),
    'SSR': bytes([0x89, 7, 4, 192, 0, 2, 9]),
    'TS': bytes([0x44, 12, 9, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
    'SEC': bytes([0x82, 4, 0xAB, 0x80]),
    'E-SEC': bytes([0x85, 5, 1, 0xAA, 0xBB]),
}


def ipv4(options: bytes) -> bytes:
    """An IPv4 header holding ``options``, padded to a whole word, and no payload."""
    options += bytes(-len(options) % 4)
    header = bytearray(bytes([0x45 + len(options) // 4, 0]) + (20 + len(options)).to_bytes(2, 'big')
                       + bytes([0x12, 0x34, 0, 0, 64, 253, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]) + options)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header)


def strip(info: 'Any', *keys: str) -> 'Any':
    """``info``, its ``keys`` dropped, as the data model it is or a :obj:`dict`."""
    mapping = {key: value for key, value in info.items() if key not in keys}
    return mapping if isinstance(info, dict) else type(info).from_dict(mapping)


def strip_items(data: 'dict[str, Any]', field: str) -> 'dict[str, Any]':
    """``data``, the ``length`` of each item of its ``field`` dropped."""
    items = data[field]
    return {**data, field: type(items)([(code, strip(item, 'length')) for code, item in items.items(multi=True)])}


class RebuildWithoutLengthTests(unittest.TestCase):
    """A rebuild without ``length`` computes the length ``make`` does, and one with it keeps it."""

    def setUp(self) -> None:
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.internet.mh.protocol import MH as MobilityHeader

        self.IPv6, self.Route, self.options, self.MH = IPv6, IPv6_Route, (HOPOPT, IPv6_Opts), MobilityHeader
        self.IPv4 = IPv4
        catcher = warnings.catch_warnings()
        catcher.__enter__()
        self.addCleanup(catcher.__exit__, None, None, None)
        warnings.simplefilter('ignore')

    def parse(self, octets: bytes, framed: bool) -> 'Any':
        """The Routing header ``octets`` parse as, behind IPv6 to :data:`DST` if ``framed``."""
        if not framed:
            return self.Route(octets, len(octets)).info
        packet = (bytes([0x60, 0, 0, 0]) + len(octets).to_bytes(2, 'big') + bytes([43, 64]) + ADDR.packed
                  + DST.packed + octets)
        (route,) = [ext for ext in self.IPv6(packet, len(packet)).extension_headers.values()
                    if isinstance(ext, self.Route)]
        return route.info

    def test_each_routing_type_rebuilds_without_length_as_make_builds(self) -> None:
        for name, (octets, fields, framed) in ROUTES.items():
            with self.subTest(type=name):
                made = self.Route.from_fields(next=NEXT, **fields).data
                self.assertEqual(made, octets)
                data = self.parse(octets, framed).to_dict()
                del data['length']
                self.assertEqual(self.Route.from_data(data).data, made)

    def test_each_routing_type_rebuilds_with_length_as_before(self) -> None:
        for name, (octets, _, framed) in ROUTES.items():
            with self.subTest(type=name):
                info = self.parse(octets, framed)
                self.assertEqual(self.Route.from_data(info).data, octets)
                self.assertEqual(self.Route.from_data(info.to_dict()).data, octets)

    def test_a_cut_capture_keeps_its_hdr_ext_len(self) -> None:
        for name, (octets, _, _) in ROUTES.items():
            if len(octets) <= 8:
                continue
            with self.subTest(type=name):
                cut = octets[:16]
                data = self.parse(cut, False).to_dict()
                self.assertIsNotNone(data.get('__short_read__'))
                rebuilt = self.Route.from_data(data).data
                self.assertEqual(rebuilt, cut)
                self.assertEqual(rebuilt[1], octets[1])

    def test_a_cut_capture_keeps_a_hdr_ext_len_its_octets_cannot_give(self) -> None:
        for name, octets in CUTS.items():
            with self.subTest(type=name):
                cut = octets[:16]
                data = self.parse(cut, False).to_dict()
                self.assertIsNotNone(data.get('__short_read__'))
                self.assertNotEqual(self.Route.from_data(strip(data, 'length')).data[1], octets[1])
                rebuilt = self.Route.from_data(data).data
                self.assertEqual(rebuilt, cut)
                self.assertEqual(rebuilt[1], octets[1])

    def test_an_rpl_header_rebuilds_each_address_at_its_width_without_length(self) -> None:
        made = self.Route.from_fields(next=NEXT, type=3, seg_left=2, dst=DST,
                                      data={'ip': [ADDR, ADDR2], 'cmpr_i': 15, 'cmpr_e': 3}).data
        self.assertEqual(made, RPL)
        for name, (octets, framed) in RPL_ROWS.items():
            with self.subTest(case=name):
                data = self.parse(octets, framed).to_dict()
                del data['length']
                self.assertEqual(self.Route.from_data(data).data[2:], octets[2:])

    def test_an_rpl_header_its_octets_cannot_place_is_refused_without_length(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        data = self.parse(RPL_AMBIGUOUS, False).to_dict()
        self.assertEqual(self.Route.from_data(data).data, RPL_AMBIGUOUS)
        del data['length']
        with self.assertRaisesRegex(ProtocolError, 'needs its length'):
            self.Route.from_data(data)

    def test_an_rpl_header_scapy_reads_short_is_refused_without_length(self) -> None:
        from unittest import mock

        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        for name, octets in RPL_SCAPY.items():
            with self.subTest(case=name), mock.patch.object(config, 'MIMIC', 'scapy'):
                data = self.parse(octets, False).to_dict()
                self.assertEqual(self.Route.from_data(data).data, octets)
                with self.assertRaisesRegex(ProtocolError, 'needs its length'):
                    self.Route.from_data(strip(data, 'length'))
        data = self.parse(RPL_SCAPY['cut'], False).to_dict()
        self.assertEqual(self.Route.from_data(strip(data, 'length')).data[2:], RPL_SCAPY['cut'][2:])
        for octets in RPL_SCAPY_HELD:
            with self.subTest(held=len(octets)), mock.patch.object(config, 'MIMIC', 'scapy'):
                data = self.parse(octets, False).to_dict()
                self.assertEqual(self.Route.from_data(strip(data, 'length')).data[2:], octets[2:])

    def test_a_segment_routing_header_rebuilds_without_last_entry(self) -> None:
        octets = ROUTES['SRH'][0]
        data = self.Route(octets, len(octets)).info.to_dict()
        self.assertEqual(self.Route.from_data(strip(data, 'last_entry', 'length')).data, octets)

    def test_an_srh_tlv_rebuilds_without_length(self) -> None:
        data = self.Route(SRH_TLV, len(SRH_TLV)).info.to_dict()
        self.assertEqual(self.Route.from_data(strip_items(data, 'tlvs')).data, SRH_TLV)

    def test_an_option_rebuilds_without_length(self) -> None:
        for cls in self.options:
            for name, octets in OPTIONS.items():
                with self.subTest(header=cls.__name__, option=name):
                    data = cls(octets, len(octets)).info.to_dict()
                    self.assertEqual(cls.from_data(data).data, octets)
                    self.assertEqual(cls.from_data(strip_items(data, 'options')).data, octets)

    def test_an_ipv4_option_rebuilds_without_length(self) -> None:
        for name, option in IPV4_OPTIONS.items():
            with self.subTest(option=name):
                octets = ipv4(option)
                data = self.IPv4(octets, len(octets)).info.to_dict()
                self.assertEqual(self.IPv4.from_data(data).data, octets)
                self.assertEqual(self.IPv4.from_data(strip_items(data, 'options')).data, octets)

    def test_an_nd_option_cut_before_its_length_rebuilds_without_length(self) -> None:
        from unittest import mock

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities import config

        for mimic in (None, 'scapy'):
            for kind, octets in ND_CUT.items():
                with self.subTest(mimic=mimic, type=kind), mock.patch.object(config, 'MIMIC', mimic):
                    data = ICMPv6(octets, len(octets)).info.to_dict()
                    self.assertEqual(ICMPv6.from_data(data).data, octets)
                    self.assertEqual(ICMPv6.from_data(strip_items(data, 'options')).data, octets)

    def test_an_nd_option_cut_after_a_length_its_fields_cannot_give_is_refused_without_length(self) -> None:
        from unittest import mock

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        for mimic, kind in ND_HELD_REFUSED:
            octets = bytes([133, 0, 0, 0, 0, 0, 0, 0, kind, 3])
            with self.subTest(mimic=mimic, type=kind), mock.patch.object(config, 'MIMIC', mimic):
                data = ICMPv6(octets, len(octets)).info.to_dict()
                self.assertEqual(ICMPv6.from_data(data).data, octets)
                with self.assertRaisesRegex(ProtocolError, 'needs its length'):
                    ICMPv6.from_data(strip_items(data, 'options'))
        for name, (octets, mimics) in ND_HELD.items():
            for mimic in mimics:
                with self.subTest(option=name, mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                    data = ICMPv6(octets, len(octets)).info.to_dict()
                    self.assertEqual(ICMPv6.from_data(strip_items(data, 'options')).data, octets)

    def test_a_cut_ipv4_header_rebuilds_its_options_without_length(self) -> None:
        for name, options in CUT_OPTIONS.items():
            octets = ipv4(options)
            for cut in (24, 28, 32):
                data = self.IPv4(octets[:cut], cut).info.to_dict()
                for label, lose in STRIPPED.items():
                    items = data['options']
                    stripped = type(items)([(code, strip(item, 'length') if lose(code) else item)
                                            for code, item in items.items(multi=True)])
                    with self.subTest(option=name, cut=cut, stripped=label):
                        self.assertEqual(self.IPv4.from_data({**data, 'options': stripped}).data, octets[:cut])

    def test_a_cut_ipv4_header_drops_trailing_eools_past_its_size_without_length(self) -> None:
        octets = ipv4(CUT_AFTER_TYPE)
        data = self.IPv4(octets[:22], 22).info.to_dict()
        items = data['options']
        # NOTE: Three more EOOLs run the options two octets past the area, so the rebuild drops two (#4078).
        given = [*items.items(multi=True), *[list(items.items(multi=True))[-1]] * 3]
        self.assertEqual(self.IPv4.from_data({**data, 'options': type(items)(given)}).data, octets[:22])
        for label, lose in STRIPPED.items():
            stripped = type(items)([(code, strip(item, 'length') if lose(code) else item) for code, item in given])
            with self.subTest(stripped=label):
                self.assertEqual(self.IPv4.from_data({**data, 'options': stripped}).data, octets[:22])

    def test_an_ah_header_rebuilds_without_length(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AH as AuthenticationHeader

        for cut in (len(AH), 16):
            with self.subTest(cut=cut):
                data = AuthenticationHeader(AH[:cut], cut).info.to_dict()
                self.assertEqual(AuthenticationHeader.from_data(data).data, AH[:cut])
                self.assertEqual(AuthenticationHeader.from_data(strip(data, 'length')).data, AH[:cut])

    def test_a_mobility_header_option_rebuilds_without_length(self) -> None:
        data = self.MH(MH, len(MH)).info.to_dict()
        self.assertEqual(self.MH.from_data(data).data, MH)
        self.assertEqual(self.MH.from_data(strip_items(data, 'options')).data, MH)

    def test_a_neighbor_discovery_option_rebuilds_without_length(self) -> None:
        from unittest import mock

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities import config

        for mimic, octets in ND.items():
            with self.subTest(mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                data = ICMPv6(octets, len(octets)).info.to_dict()
                self.assertEqual(ICMPv6.from_data(data).data, octets)
                self.assertEqual(ICMPv6.from_data(strip_items(data, 'options')).data, octets)


if __name__ == '__main__':
    unittest.main()
