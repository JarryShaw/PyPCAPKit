# -*- coding: utf-8 -*-
"""IPv6-Route reads a Segment Routing Header, a CRH-16 and a CRH-32 by their fields (GitHub issue #2984).

A Segment Routing Header (RFC 8754 section 2) is read as its Last Entry, Flags, Tag,
Segment List and TLVs, the Pad1, PadN and HMAC TLVs by their own layouts (section
2.1) and any other as its type, Length and data. A CRH (RFC 9631 section 3) is read as
its SIDs. Each was read as opaque data. A rule a parse reads past warns on a parse and
a rebuild and is refused on a construction (#3234); a Segment List or a TLV past the
header is a structural failure, which IPv6 keeps as raw. Under ``PCAPKIT_MIMIC`` each
engine is followed as the Mimic Mode table has it. Every case builds its own octets, so
this is the unit tier.

"""
from __future__ import annotations

import ipaddress
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the rules of three routing types, case by case.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')
#: Every ``PCAPKIT_MIMIC`` value.
VALUES = (None, *ENGINES)
#: Two segments.
ADDRS = ('2001:db8::1', '2001:db8::2')
A1, A2 = (ipaddress.IPv6Address(addr).packed for addr in ADDRS)
#: An HMAC Key ID of 1.
KEY = bytes([0, 0, 0, 1])
#: An HMAC TLV with the D flag set and an HMAC of 32 octets.
HMAC = bytes([5, 38, 0x80, 0]) + KEY + bytes(range(32))
#: An HMAC TLV with an HMAC of 8 octets, 16 octets in all.
HMAC8 = bytes([5, 14, 0, 0]) + KEY + bytes(8)


def srh(seg_left: int, last_entry: int, segments: bytes, tlvs: bytes = b'', *,
        flags: int = 0, tag: int = 0) -> bytes:
    """A Segment Routing Header, next header TCP, its Hdr Ext Len counting the octets given."""
    hdr_ext_len = (len(segments) + len(tlvs)) // 8
    return bytes([6, hdr_ext_len, 4, seg_left, last_entry, flags, tag >> 8, tag & 0xff]) + segments + tlvs


def crh(type_: int, seg_left: int, sids: bytes) -> bytes:
    """A CRH of ``type_``, next header TCP, ``sids`` its type-specific data."""
    return bytes([6, (len(sids) - 4) // 8, type_, seg_left]) + sids


#: A Segment Routing Header breaking no rule: Segments Left 2, the O-flag, a Tag and an HMAC TLV.
GOOD = srh(2, 1, A1 + A2, HMAC, flags=0x20, tag=0x1234)


def message(code: str, text: str) -> str:
    """What a rule ``[code]`` breaks is warned of or refused as."""
    return f'IPv6-Route: [{code}] invalid format: {text}'


def read(data: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``data`` and rebuild it, each with what it warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with warnings.catch_warnings(record=True) as parsed:
        warnings.simplefilter('always')
        proto = IPv6_Route(data)
    with warnings.catch_warnings(record=True) as rebuilt:
        warnings.simplefilter('always')
        octets = IPv6_Route.from_data(proto.info).data
    return proto, [str(item.message) for item in parsed], octets, [str(item.message) for item in rebuilt]


def construct(route: bytes, fields: 'Any') -> 'tuple[bytes, list[str]]':
    """``route`` made from ``fields``, as ``data``, with what it warned of."""
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    with warnings.catch_warnings(record=True) as made:
        warnings.simplefilter('always')
        octets = IPv6_Route.from_fields(next=6, type=route[2], seg_left=route[3], data=fields, payload=TCP).data
    return octets, [str(item.message) for item in made]


def under_ipv6(route: bytes) -> 'tuple[str, bool, list[str]]':
    """``route`` behind IPv6: the protocol chain, whether it rebuilds, and what both warned of."""
    from pcapkit.protocols.internet.ipv6.protocol import IPv6

    packet = wire.ipv6(route + TCP, nxt=43)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        ip = IPv6(packet)
        exact = IPv6.from_data(ip.info).data == packet
    return str(ip.protochain), exact, [str(item.message) for item in caught]


class RuleTests(unittest.TestCase):
    """Shared assertions for a rule a parse reads past."""

    def assertWarnsAsUnset(self, route: bytes, warned: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``route`` warns ``warned`` on a parse and a rebuild, and is refused on a construction."""
        from pcapkit.utilities.exceptions import ProtocolError

        data = route + TCP
        proto, parsed, octets, rebuilt = read(data)
        self.assertEqual((parsed, rebuilt, octets.hex()), (warned, warned, data.hex()))
        with self.assertRaisesRegex(ProtocolError, re.escape(warned[0])):
            construct(route, proto.info.to_dict())

    def assertSilent(self, route: bytes) -> None:  # pylint: disable=invalid-name
        """``route`` is read, rebuilt and built from its ``to_dict()`` silently, byte for byte."""
        data = route + TCP
        proto, parsed, octets, rebuilt = read(data)
        built, made = construct(route, proto.info.to_dict())
        self.assertEqual((parsed, rebuilt, made), ([], [], []))
        self.assertEqual((octets.hex(), built.hex()), (data.hex(), data.hex()))
        self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')

    def assertRefused(self, route: bytes, refused: str) -> None:  # pylint: disable=invalid-name
        """``route`` is refused as ``refused``, and IPv6 keeps it as raw, quietly."""
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                IPv6_Route(route + TCP)
        self.assertEqual(under_ipv6(route), ('IPv6:IPv6_Route', True, []))


class SegmentRoutingHeaderTests(RuleTests):
    """A Segment Routing Header, by RFC 8754."""

    def test_a_header_is_read_by_its_fields(self) -> None:
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.protocols.internet.ipv6_route.data import HMACTLV, SRH

        proto, parsed, octets, rebuilt = read(GOOD + TCP)
        info = proto.info
        self.assertIsInstance(info, SRH)
        self.assertEqual((info.type, info.seg_left, info.length, info.last_entry, info.tag),
                         (Routing.Segment_Routing_Header, 2, 80, 1, 0x1234))
        self.assertEqual((info.flags.oam, info.flags.unassigned), (True, 0))
        self.assertEqual(info.segments, tuple(ipaddress.IPv6Address(addr) for addr in ADDRS))
        tlv, = info.tlvs.getlist(SRHTLV.HMAC_TLV)
        self.assertIsInstance(tlv, HMACTLV)
        self.assertEqual((tlv.type, tlv.change, tlv.length, tlv.dst_disabled, tlv.reserved, tlv.key_id, tlv.hmac),
                         (SRHTLV.HMAC_TLV, False, 40, True, 0, 1, bytes(range(32))))
        self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], (GOOD + TCP).hex()))
        self.assertEqual(str(proto.protochain), 'IPv6-Route:TCP')

    def test_a_header_is_made_from_its_fields(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV

        hmac = (SRHTLV.HMAC_TLV, {'dst_disabled': True, 'key_id': 1, 'hmac': bytes(range(32))})
        for value in VALUES:
            for flags in ({'oam': True}, {'flags': {'oam': True}}):
                with self.subTest(mimic=value, flags=flags), mimic(value):
                    built, made = construct(GOOD, {'segments': list(ADDRS), 'tag': 0x1234, 'tlvs': [hmac], **flags})
                    self.assertEqual((built.hex(), made), ((GOOD + TCP).hex(), []))
                    self.assertSilent(GOOD)

    def test_a_tlv_of_no_format_of_its_own(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.protocols.internet.ipv6_route.data import UnknownTLV

        # type 1 is Reserved (RFC 8754 s8.2), though Scapy reads it as draft-06's Ingress Node TLV
        route = srh(0, 0, A1, bytes([7, 2, 0xaa, 0xbb, 0x87, 2, 0xcc, 0xdd, 1, 4]) + bytes(4) + bytes([4, 0]))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertSilent(route)
                tlvs = [tlv for _, tlv in read(route + TCP)[0].info.tlvs.items(multi=True)]
                self.assertEqual([type(tlv) for tlv in tlvs[:3]], [UnknownTLV] * 3)
                self.assertEqual([(tlv.type, tlv.change, tlv.length, tlv.data) for tlv in tlvs[:3]],
                                 [(SRHTLV(7), False, 4, b'\xaa\xbb'), (SRHTLV(0x87), True, 4, b'\xcc\xdd'),
                                  (SRHTLV.Reserved_1, False, 6, bytes(4))])

    def test_a_segment_list_past_hdr_ext_len_is_refused(self) -> None:
        # Last Entry 1 needs 32 octets of segments, where Hdr Ext Len 2 gives 16
        route = srh(0, 1, A1)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertRefused(route, message('TypeNo 4', 'Last Entry 1 runs past Hdr Ext Len 2'))

    def test_a_cut_last_entry_is_not_checked(self) -> None:
        route = srh(0, 1, A1)
        for size in (4, 3):
            with self.subTest(size=size):
                proto, parsed, octets, rebuilt = read(route[:size])
                self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], route[:size].hex()))

    def test_a_last_entry_read_whole_is_checked_past_a_cut(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        # a cut past Last Entry, the data's first octet, leaves it read, so both its rules hold (#3890)
        refused, left = srh(0, 1, A1), srh(3, 0, A1)
        warned = [message('TypeNo 4', 'Segments Left 3, more than 1 segment(s)')]
        for size in (5, 6, 8, 12, 23):
            with self.subTest(size=size):
                with warnings.catch_warnings(), self.assertRaisesRegex(
                        ProtocolError, re.escape(message('TypeNo 4', 'Last Entry 1 runs past Hdr Ext Len 2'))):
                    warnings.simplefilter('ignore')
                    IPv6_Route(refused[:size])
                proto, parsed, octets, rebuilt = read(left[:size])
                self.assertEqual((parsed, rebuilt, octets.hex()), (warned, warned, left[:size].hex()))

    def test_segments_left_above_last_entry(self) -> None:
        route = srh(3, 1, A1 + A2)
        warned = [message('TypeNo 4', 'Segments Left 3, more than 2 segment(s)')]
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                if value in (None, 'wireshark'):
                    self.assertWarnsAsUnset(route, warned)
                else:
                    self.assertSilent(route)
        # Segments Left equal to Last Entry plus one is the first segment to visit
        self.assertSilent(srh(2, 1, A1 + A2))

    def test_an_unassigned_flag(self) -> None:
        # the unassigned bits run either side of the O-flag, 0x20, and each run rebuilds as captured
        for flags, unassigned in ((0x21, 0x01), (0xa0, 0x80), (0x40, 0x40), (0xff, 0xdf)):
            route = srh(1, 0, A1, flags=flags)
            warned = [message('TypeNo 4', f'unassigned Flags {unassigned:#04x} set')]
            for value in VALUES:
                with self.subTest(flags=flags, mimic=value), mimic(value):
                    if value is None:
                        self.assertWarnsAsUnset(route, warned)
                    else:
                        self.assertSilent(route)
                    info = read(route + TCP)[0].info
                    self.assertEqual((info.flags.oam, info.flags.unassigned), (bool(flags & 0x20), unassigned))

    def test_a_padding_tlv(self) -> None:
        pad1 = 'Pad1 next to another padding TLV'
        cases = {
            'PadN of Length 6': (bytes([4, 6]) + bytes(6), [message('TLVNo 4', 'Length 6, more than 5')]),
            'PadN not zero': (bytes([4, 2, 1, 0, 4, 2, 0, 0]),
                              [message('TLVNo 4', 'padding 0100 is not zero')]),
            'Pad1 then PadN': (b'\x00' + bytes([4, 5]) + bytes(5), [message('TLVNo 4', pad1)]),
            'PadN then Pad1': (bytes([4, 5]) + bytes(5) + b'\x00', [message('TLVNo 0', pad1)]),
            # a run of padding TLVs breaks RFC 8754 s2.1.1.1 once, at the TLV that first breaks it
            'Pad1 twice then PadN': (b'\x00\x00' + bytes([4, 4]) + bytes(4), [message('TLVNo 0', pad1)]),
            'eight Pad1': (bytes(8), [message('TLVNo 0', pad1)]),
            'PadN twice then Pad1': (bytes([4, 0, 4, 3]) + bytes(3) + b'\x00', [message('TLVNo 0', pad1)]),
            'two runs': (b'\x00\x00' + bytes([7, 0]) + b'\x00' + bytes([4, 1, 0]),
                         [message('TLVNo 0', pad1), message('TLVNo 4', pad1)]),
        }
        for label, (tlvs, warned) in cases.items():
            route = srh(1, 0, A1, tlvs)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    if value is None:
                        self.assertWarnsAsUnset(route, warned)
                    else:
                        self.assertSilent(route)
        # a PadN of Length 5 is the most RFC 8754 s2.1.1.2 allows, and a run of PadN TLVs breaks no rule
        self.assertSilent(srh(1, 0, A1, bytes([4, 5]) + bytes(5) + bytes([7, 7]) + bytes(7)))
        self.assertSilent(srh(1, 0, A1, bytes([4, 0, 4, 2, 0, 0, 4, 0])))

    def test_an_hmac_tlv(self) -> None:
        cases = {
            'RESERVED set': (bytes([5, 38, 0, 1]) + KEY + bytes(range(32)),
                             message('TLVNo 5', 'RESERVED 0x0001, not zero')),
            'HMAC of 7 octets': (bytes([5, 13, 0, 0]) + KEY + bytes(range(7)) + b'\x00',
                                 message('TLVNo 5', 'HMAC of 7 octet(s), not a multiple of 8 up to 32')),
            'HMAC of 40 octets': (bytes([5, 46, 0, 0]) + KEY + bytes(range(40)),
                                  message('TLVNo 5', 'HMAC of 40 octet(s), not a multiple of 8 up to 32')),
        }
        for label, (tlvs, warned) in cases.items():
            route = srh(1, 0, A1, tlvs)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    if value is None:
                        self.assertWarnsAsUnset(route, [warned])
                    else:
                        self.assertSilent(route)

    def test_an_hmac_tlv_whose_length_is_short_of_its_fields(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV

        # Length 4, short of the 6 octets of its flags and Key ID, then a PadN of Length 0
        route = srh(1, 0, A1, bytes([5, 4, 0, 0, 0, 0, 4, 0]))
        warned = [f'Field tlvs has an option whose Length disagrees with its fields: {SRHTLV.HMAC_TLV!r} '
                  'at offset 0 of 8 declares 6 octet(s), fewer than its fields take']
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                if value in (None, 'wireshark'):
                    self.assertWarnsAsUnset(route, warned)
                else:
                    self.assertSilent(route)

    def test_an_hmac_tlv_off_its_alignment(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 8754 s2.1.2 aligns an HMAC TLV 8n from the start of the header, where the TLVs start too
        cases = (
            (A1, bytes([4, 0]) + HMAC8 + bytes([4, 4]) + bytes(4), 26),
            (A1, bytes([7, 2, 0xaa, 0xbb]) + HMAC8 + bytes([4, 2, 0, 0]), 28),
            (A1 + A2, b'\x00' + HMAC8 + bytes([4, 5]) + bytes(5), 41),
        )
        for segments, tlvs, offset in cases:
            route = srh(1, len(segments) // 16 - 1, segments, tlvs)
            warned = [message('TLVNo 5', f'offset {offset} from the start of the header, not a multiple of 8')]
            for value in VALUES:
                with self.subTest(offset=offset, mimic=value), mimic(value):
                    if value is None:
                        self.assertWarnsAsUnset(route, warned)
                    else:
                        self.assertSilent(route)
        # one 8n from the start of the header breaks no rule, after another TLV too
        self.assertSilent(srh(1, 0, A1, bytes([7, 6]) + bytes(6) + HMAC8))
        # raw octets that leave one off its alignment are refused on a construction
        route = srh(1, 0, A1, bytes([7, 0]) + HMAC8 + bytes([4, 4]) + bytes(4))
        fields = {'segments': [ADDRS[0]], 'tlvs': [bytes([7, 0]) + HMAC8]}
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                if value is None:
                    with self.assertRaisesRegex(ProtocolError, re.escape(message(
                            'TLVNo 5', 'offset 26 from the start of the header, not a multiple of 8'))):
                        construct(route, fields)
                else:
                    built, made = construct(route, fields)
                    self.assertEqual((built.hex(), made), ((route + TCP).hex(), []))

    def test_a_tlv_past_the_header_is_refused(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV

        route = srh(1, 0, A1, bytes([7, 10]) + bytes(6))
        refused = (f'Field tlvs has an option that runs past the end of the data: {SRHTLV(7)!r} '
                   'at offset 0 of 8, with only 8 octet(s) of it present')
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertRefused(route, refused)

    def test_a_cut_header_round_trips(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for value in VALUES:
            # Scapy refuses an odd Hdr Ext Len cut before its first eight octets (#3355)
            for size in range(8 if value == 'scapy' else 1, len(GOOD)):
                with self.subTest(mimic=value, size=size), mimic(value):
                    proto, parsed, octets, rebuilt = read(GOOD[:size])
                    self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], GOOD[:size].hex()))
                    self.assertEqual(IPv6_Route.from_data(proto.info.to_dict()).data.hex(), GOOD[:size].hex())

    def test_fresh_tlvs_are_padded_to_8_octets(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.protocols.internet.ipv6_route.schema import PadTLV, UnknownTLV

        pad = (SRHTLV.PadN_TLV, {'length': 6})
        hmac = (SRHTLV.HMAC_TLV, {'key_id': 1, 'hmac': bytes(8)})
        schemas = [PadTLV(type=SRHTLV.PadN_TLV, len=0, padding=b''), UnknownTLV(type=SRHTLV(7), len=2, data=b'ab')]
        for tlvs, area in (([(7, {'data': b'ab'})], bytes([7, 2, 0x61, 0x62, 4, 2, 0, 0])),
                           # the padding after a TLV puts an HMAC TLV 8n from the start of the header
                           ([(7, {'data': b'ab'}), hmac], bytes([7, 2, 0x61, 0x62, 4, 2, 0, 0]) + HMAC8),
                           ([pad, (7, {'data': bytes(5)}), pad], bytes([7, 5]) + bytes(5) + b'\x00'),
                           ([bytes([7, 0])], bytes([7, 0, 4, 4]) + bytes(4)),
                           ([bytes([4, 0]), b'\x00'], b''),
                           (schemas, bytes([7, 2, 0x61, 0x62, 4, 2, 0, 0]))):
            with self.subTest(tlvs=tlvs):
                route = srh(0, 0, A1, area)
                built, made = construct(route, {'segments': [ADDRS[0]], 'tlvs': tlvs})
                self.assertEqual((built.hex(), made), ((route + TCP).hex(), []))

    def test_the_maker_refuses_what_it_cannot_write(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, UnexpectedKeyword

        cases = (
            ({'segments': []}, ProtocolError, r'Segment Routing Header needs at least one segment$'),
            ({'segments': list(ADDRS), 'last_entry': 0}, ProtocolError,
             r'invalid Last Entry: 0, not 1, the index of the last segment$'),
            ({'segments': [ADDRS[0]], 'unassigned': 0x20}, ProtocolError,
             r'invalid unassigned flags: 0x20 sets the O-flag$'),
            ({'segments': [ADDRS[0]], 'tag': 0x10000}, ProtocolError, r'Tag'),
            ({'segments': [True]}, FieldValueError, r''),
            ({'segments': [ADDRS[0]], 'tlvs': [b'']}, ProtocolError, r"invalid TLV: b'' holds no type octet$"),
            ({'segments': [ADDRS[0]], 'tlvs': [('HMAC_TLV', {})]}, ProtocolError, r'TLV type'),
            ({'segments': [ADDRS[0]], 'tlvs': [(7, {'data': 'ab'})]}, ProtocolError,
             r"\[TLVNo 7\] invalid data: must be bytes, not 'ab'$"),
            ({'segments': [ADDRS[0]], 'tlvs': [(7, {'data': bytes(256)})]}, ProtocolError, r'TLV Length'),
            ({'segments': [ADDRS[0]], 'tlvs': [(SRHTLV.HMAC_TLV, {'hmac': 'ab'})]}, ProtocolError,
             r"\[TLVNo 5\] invalid HMAC: must be bytes, not 'ab'$"),
            ({'segments': [ADDRS[0]], 'tlvs': [(SRHTLV.HMAC_TLV, {'reserved': 0x8000})]}, ProtocolError,
             r'HMAC RESERVED bits'),
            ({'segments': [ADDRS[0]], 'tlvs': [(SRHTLV.HMAC_TLV, {'kye_id': 1})]}, UnexpectedKeyword,
             r"'kye_id' \(did you mean 'key_id'\?\)"),
            ({'segments': [ADDRS[0]], 'tlvs': [(SRHTLV.PadN_TLV, {'lenght': 3})]}, UnexpectedKeyword,
             r"'lenght' \(did you mean 'length'\?\)"),
        )
        for fields, error, pattern in cases:
            with self.subTest(fields=fields), self.assertRaisesRegex(error, pattern):
                construct(GOOD, fields)

    def test_the_padding_maker_refuses_a_length_it_cannot_carry(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        maker = IPv6_Route.__new__(IPv6_Route)._make_srh_tlv_pad  # pylint: disable=protected-access
        self.assertEqual(maker(SRHTLV.Pad1_TLV).pack(), b'\x00')
        self.assertEqual(maker(SRHTLV.PadN_TLV, padding=b'\x00\x00').pack(), bytes([4, 2, 0, 0]))
        self.assertEqual(maker(SRHTLV.PadN_TLV, length=4, padding=b'\x01').pack(), bytes([4, 2, 1, 0]))
        for code, kwargs, pattern in ((SRHTLV.Pad1_TLV, {'length': 2}, 'must be 1 for a Pad1 TLV, not 2'),
                                      (SRHTLV.Pad1_TLV, {'length': True}, 'must be 1 for a Pad1 TLV, not True'),
                                      (SRHTLV.PadN_TLV, {'length': 1}, 'invalid length: 1'),
                                      (SRHTLV.PadN_TLV, {'length': 258}, 'invalid length: 258'),
                                      (SRHTLV.PadN_TLV, {'padding': 'ab'}, "must be bytes, not 'ab'")):
            with self.subTest(code=code, kwargs=kwargs), self.assertRaisesRegex(ProtocolError, re.escape(pattern)):
                maker(code, **kwargs)

    def test_a_registered_tlv_pair_reads_and_makes(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.protocols.internet.ipv6_route.data import UnknownTLV
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.internet.ipv6_route.schema import UnknownTLV as Schema_UnknownTLV

        seen = []  # type: list[str]

        def parse(schema: 'Any', *, tlvs: 'Any') -> 'Any':
            seen.append('read')
            return UnknownTLV(type=schema.type, change=False, length=schema.len + 2, data=schema.data[::-1])

        def make(code: 'Any', tlv: 'Any' = None, *, data: bytes = b'', **kwargs: 'Any') -> 'Any':
            seen.append('make')
            data = tlv.data[::-1] if tlv is not None else data
            return Schema_UnknownTLV(type=code, len=len(data), data=data)

        route = srh(0, 0, A1, bytes([7, 2, 0xaa, 0xbb, 4, 2, 0, 0]))
        with mock.patch.dict(IPv6_Route.__dict__['__srh_tlv__'], {SRHTLV(7): (parse, make)}):
            proto, parsed, octets, rebuilt = read(route + TCP)
            tlv = proto.info.tlvs.getlist(SRHTLV(7))[0]
            built, _ = construct(route, {'segments': [ADDRS[0]], 'tlvs': [(7, {'data': b'\xaa\xbb'})]})
        self.assertEqual((tlv.data, parsed, rebuilt, octets.hex()), (b'\xbb\xaa', [], [], (route + TCP).hex()))
        self.assertEqual(built.hex(), (route + TCP).hex())
        self.assertEqual(seen[:2], ['read', 'make'])

    def test_a_cut_tlv_stands_where_its_reader_and_maker_take_the_cut(self) -> None:
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.protocols.internet.ipv6_route.data import UnknownTLV
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.internet.ipv6_route.schema import UnknownTLV as Schema_UnknownTLV
        from pcapkit.utilities.exceptions import ProtocolError

        def parse(schema: 'Any', *, tlvs: 'Any') -> 'Any':
            if not any(schema.data):
                raise ProtocolError('no data')
            return UnknownTLV(type=schema.type, change=False, length=schema.len + 2, data=schema.data)

        def make(code: 'Any', tlv: 'Any' = None, **kwargs: 'Any') -> 'Any':
            return Schema_UnknownTLV(type=code, len=0, data=b'')

        route = srh(0, 0, A1, bytes([7, 6, 1]) + bytes(5))
        with mock.patch.dict(IPv6_Route.__dict__['__srh_tlv__'], {SRHTLV(7): (parse, make)}):
            # the zeros the cut leaves are refused by the reader, then the maker writes another Length
            for size, refused in ((26, 'TLV cut short: no data'), (27, 'TLV cut short does not rebuild as captured')):
                with self.subTest(size=size), self.assertRaisesRegex(ProtocolError, re.escape(f'[TLVNo 7] {refused}')):
                    IPv6_Route(route[:size])


class CompactRoutingHeaderTests(RuleTests):
    """A CRH-16 and a CRH-32, by RFC 9631."""

    #: The data of a CRH of an even Hdr Ext Len, which Scapy reads whole, and the SIDs it holds, by type.
    EVEN = ((5, bytes(range(1, 5)), 2), (6, bytes(range(1, 21)), 5))

    def test_a_header_is_read_as_its_sids(self) -> None:
        from pcapkit.const.ipv6.routing import Routing
        from pcapkit.protocols.internet.ipv6_route.data import CRH

        for type_, sids in ((5, (0x0102, 0x0304, 0x0506, 0x0708, 0x090a, 0x0b0c)),
                            (6, (0x01020304, 0x05060708, 0x090a0b0c))):
            route = crh(type_, 2, bytes(range(1, 13)))
            for value in (None, 'wireshark', 'dpkt'):
                with self.subTest(type=type_, mimic=value), mimic(value):
                    info = read(route + TCP)[0].info
                    self.assertIsInstance(info, CRH)
                    self.assertEqual((info.type, info.seg_left, info.length, info.sids),
                                     (Routing(type_), 2, 16, sids))
                    self.assertSilent(route)
                    self.assertEqual(construct(route, {'sids': list(sids)}), ((route + TCP), []))

    def test_sids_are_padded_with_zeros(self) -> None:
        for type_, sids, data in ((5, [1, 2, 3], bytes([0, 1, 0, 2, 0, 3]) + bytes(6)),
                                  (5, [], bytes(4)),
                                  (6, [1], bytes([0, 0, 0, 1])),
                                  (6, [1, 2], bytes([0, 0, 0, 1, 0, 0, 0, 2]) + bytes(4))):
            route = crh(type_, 0, data)
            with self.subTest(type=type_, sids=sids):
                self.assertEqual(construct(route, {'sids': sids}), ((route + TCP), []))
                # SID 0 is valid (RFC 9631 s9), so the padding reads back as SIDs
                self.assertEqual(read(route + TCP)[0].info.sids[:len(sids)], tuple(sids))

    def test_padding_is_not_checked(self) -> None:
        # the header counts no SIDs, so 5 SIDs and their 2 octets of padding build as 6, and padding other
        # than 0 reads as a SID; Scapy reads an odd Hdr Ext Len's header short, as below
        self.assertEqual(construct(crh(5, 0, bytes(12)), {'sids': [1, 2, 3, 4, 5]}),
                         construct(crh(5, 0, bytes(12)), {'sids': [1, 2, 3, 4, 5, 0]}))
        route = crh(5, 1, bytes([0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 7, 7]))
        for value in (None, 'wireshark', 'dpkt'):
            with self.subTest(mimic=value), mimic(value):
                self.assertSilent(route)
                self.assertEqual(read(route + TCP)[0].info.sids, (1, 2, 3, 4, 5, 0x0707))

    def test_a_sid_too_wide_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for type_, sid in ((5, 0x10000), (6, 0x100000000), (5, -1)):
            with self.subTest(type=type_, sid=sid), self.assertRaisesRegex(ProtocolError, 'SID'):
                construct(crh(type_, 0, bytes(4)), {'sids': [sid]})

    def test_segments_left_above_the_sids(self) -> None:
        for type_, data, count in self.EVEN:
            route = crh(type_, count + 1, data)
            warned = message(f'TypeNo {type_}', f'Segments Left {count + 1}, more than {count} SID(s)')
            for value in VALUES:
                with self.subTest(type=type_, mimic=value), mimic(value):
                    if value is None:
                        self.assertWarnsAsUnset(route, [warned])
                    elif value == 'wireshark':
                        self.assertRefused(route, warned)
                    else:
                        self.assertSilent(route)

    def test_segments_left_equal_to_the_sids(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 9631 s5 decrements Segments Left before it indexes the SIDs, so this one is valid
        for type_, data, count in self.EVEN:
            route = crh(type_, count, data)
            refused = message(f'TypeNo {type_}', f'Segments Left {count} indexes past {count} SID(s)')
            for value in VALUES:
                with self.subTest(type=type_, mimic=value), mimic(value):
                    if value == 'wireshark':
                        self.assertRefused(route, refused)
                        with self.assertRaisesRegex(ProtocolError, re.escape(refused)):
                            construct(route, {'sids': list(range(1, count + 1))})
                    else:
                        self.assertSilent(route)

    def test_a_rebuild_under_wireshark_warns(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        route = crh(5, 2, bytes(range(1, 5)))
        info = IPv6_Route(route + TCP).info
        with mimic('wireshark'), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            octets = IPv6_Route.from_data(info).data
        self.assertEqual(octets.hex(), (route + TCP).hex())
        self.assertEqual([str(item.message) for item in caught],
                         [message('TypeNo 5', 'Segments Left 2 indexes past 2 SID(s)')])

    def test_an_odd_hdr_ext_len_under_scapy(self) -> None:
        # Scapy 2.8.0 reads a CRH as ``IPv6ExtHdrRouting``, which leaves an odd Hdr Ext Len's last eight
        # octets to the next layer (#3405)
        route = crh(5, 1, bytes(range(1, 13)))
        with mimic('scapy'):
            proto, parsed, octets, rebuilt = read(route + TCP)
        self.assertEqual((proto.info.sids, proto.info.length), ((0x0102, 0x0304), 16))
        self.assertEqual((parsed, rebuilt, octets.hex()), ([], [], (route + TCP).hex()))
        self.assertEqual(proto.payload.data[:8], route[8:])


if __name__ == '__main__':
    unittest.main()
