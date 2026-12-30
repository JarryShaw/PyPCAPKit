# -*- coding: utf-8 -*-
"""Each Internet-layer Mimic Mode verdict moved onto ``engine_verdict``, under every engine and unset (#4198).

IPv4, IPv6, IPv6-Route, HOPOPT, IPv6-Opts, IPv6-Ext, Shim6, HIP, IGMPv3 and MH read
their verdicts from a table in their ``const`` module. Each site's verdict is pinned under
each engine and unset; a callable entry, worked out from the octets, is pinned for
the octets it decides on; and a site of each new kind is pinned on a parse, a
rebuild and a construction: a value its RFC allows that an engine flags or refuses,
and a structural refusal an engine lifts.

"""
from __future__ import annotations

import importlib
import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic, spki_key
from tests.foundation import _roundtrip as wire
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import trailer

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): hand-picked cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: Engines reading a value silently, by verdict: every one, or DPKT and Scapy alone.
EVERY = {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'}
DPKT_SCAPY = {'dpkt': 'accept', 'scapy': 'accept'}
WIRESHARK = {'wireshark': 'accept'}

#: Each fixed entry, by ``mimic`` module of :mod:`pcapkit.protocols.internet` and table.
FIXED = {
    ('ipv4', 'MIMIC_RULES'): {
        'trailer': DPKT_SCAPY, 'tso': EVERY, 'route_pointer': DPKT_SCAPY, 'route_boundary': DPKT_SCAPY,
        'ts_pointer': EVERY, 'ts_boundary': EVERY,
    },
    ('ipv6', 'MIMIC_RULES'): {'jumbogram': DPKT_SCAPY, 'empty': {'wireshark': 'flag'}},
    ('ipv6_ext', 'MIMIC_RULES'): {'tid_len': WIRESHARK, 'seed': WIRESHARK, 'ipv6_ext': WIRESHARK},
    ('shim6', 'MIMIC_RULES'): {'shim6': WIRESHARK},
    ('hip', 'MIMIC_RULES'): {'cipher': WIRESHARK, 'id_list': WIRESHARK},
    ('ipv6_route', 'MIMIC_RULES'): {
        'rt0_length': DPKT_SCAPY, 'rt0_seg_left': DPKT_SCAPY, 'rpl_pad': DPKT_SCAPY, 'srh_seg_left': DPKT_SCAPY,
        'crh_seg_left': {'wireshark': 'refuse', **DPKT_SCAPY}, 'crh_seg_left_last': {'wireshark': 'refuse'},
        'srh_flags': EVERY, 'pad_tlv': EVERY, 'hmac_tlv': EVERY, 'rpl_elided': WIRESHARK,
        'rpl_pad_length': {'scapy': 'refuse'},
    },
}


def table(package: str, name: str) -> Any:
    """The table ``name`` of :mod:`pcapkit.protocols.internet` ``package``'s ``mimic`` module."""
    return getattr(importlib.import_module(f'pcapkit.protocols.internet.{package}.mimic'), name)


def verdict(package: str, name: str, site: str, value: Optional[str], *args: Any) -> Any:
    """The verdict ``engine_verdict`` gives at ``site`` under ``value``."""
    from pcapkit.utilities.conformance import engine_verdict

    with mimic(value):
        return engine_verdict(table(package, name)[site], *args)


class TableTests(unittest.TestCase):
    """Each fixed entry, and each callable one for the octets it decides on."""

    def test_fixed_entries(self) -> None:
        for (package, name), sites in FIXED.items():
            for site, verdicts in sites.items():
                for value in ENGINES:
                    with self.subTest(table=f'{package}.{name}', site=site, mimic=value):
                        expected = verdicts.get(value) if value else None
                        self.assertEqual(verdict(package, name, site, value), expected)

    def test_type2_length(self) -> None:
        for length, wireshark in ((0, 'refuse'), (1, 'refuse'), (3, None), (4, None)):
            for value, expected in zip(ENGINES, (None, wireshark, 'accept', 'accept')):
                with self.subTest(length=length, mimic=value):
                    self.assertEqual(verdict('ipv6_route', 'MIMIC_RULES', 'type2_length', value, length), expected)

    def test_rpl_length(self) -> None:
        # Hdr Ext Len, the octets past Addresses[n-1], an address's octets, Pad.
        for args, wireshark in (((1, -32, 16, 0), None), ((1, -8, 16, 0), 'refuse'), ((1, -8, 16, 8), 'accept'),
                                ((0, -8, 16, 0), 'accept'), ((1, 3, 16, 0), 'accept')):
            for value, expected in zip(ENGINES, (None, wireshark, 'accept', 'accept')):
                with self.subTest(args=args, mimic=value):
                    self.assertEqual(verdict('ipv6_route', 'MIMIC_RULES', 'rpl_length', value, *args), expected)

    def test_rpl_seg_left(self) -> None:
        # Hdr Ext Len, the octets past Addresses[n-1], an address's octets, Segments Left.
        for args, wireshark in (((2, 0, 16, 5), None), ((2, 16, 16, 2), 'accept'), ((2, -40, 16, 1), 'accept'),
                                ((0, 0, 16, 1), None), ((1, -8, 16, 1), 'accept'), ((1, -8, 16, 2), None)):
            for value, expected in zip(ENGINES, (None, wireshark, 'accept', 'accept')):
                with self.subTest(args=args, mimic=value):
                    self.assertEqual(verdict('ipv6_route', 'MIMIC_RULES', 'rpl_seg_left', value, *args), expected)

    def test_igmpv3_past(self) -> None:
        for beyond, wireshark in ((True, 'refuse'), (False, None)):
            for value, expected in zip(ENGINES, (None, wireshark, None, 'accept')):
                with self.subTest(beyond=beyond, mimic=value):
                    self.assertEqual(verdict('igmpv3', 'MIMIC_RULES', 'past', value, beyond), expected)


class SiteTests(unittest.TestCase):
    """A site of each kind, on a parse, a rebuild and a construction."""

    def setUp(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        self.ProtocolError = ProtocolError

    def test_version_gates_are_structural(self) -> None:
        from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        udp = wire.udp(b'4198')
        for cls, octets in ((Shim6, bytes.fromhex('1100008000000000') + udp),
                            (IPv6_Ext, bytes.fromhex('1100000000000000') + udp)):
            refused = f'{cls.__name__}: invalid version: must be 6, not 4'
            for value in ENGINES:
                with self.subTest(protocol=cls.__name__, mimic=value), mimic(value):
                    if value == 'wireshark':
                        with collect_protocol_warnings() as caught:
                            layer = cls._from_parent(io.BytesIO(octets), len(octets), version=4, alias=140)  # type: Any
                        self.assertEqual((type(layer), caught), (cls, []))
                    else:
                        with self.assertRaisesRegex(self.ProtocolError, f'^{re.escape(refused)}$'):
                            cls._from_parent(io.BytesIO(octets), len(octets), version=4, alias=140)

    def test_an_empty_ipv6_payload_is_flagged_by_wireshark_alone(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        raw = bytes.fromhex('60000000') + b'\x00\x00' + bytes([17, 64]) + bytes(range(32)) + wire.udp(b'4198')
        warned = 'IPv6: Payload Length 0 leaves no payload for Next Header 17'
        for value in ENGINES:
            # the datagram past a Payload Length of 0 is warned of under every value (#4323)
            expected = [trailer(len(raw) - 40)] + ([warned] if value == 'wireshark' else [])
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = IPv6(raw, len(raw))
                self.assertEqual(caught, expected)
                with collect_protocol_warnings() as caught:
                    IPv6.from_data(layer.info)
                self.assertEqual(caught, expected)

    def test_a_crh_segments_left_at_its_count_is_refused_by_wireshark_alone(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        raw = bytes([59, 1, 5, 6, 0, 0, 0, 0]) + bytes(range(8))
        refused = 'IPv6-Route: [TypeNo 5] invalid format: Segments Left 6 indexes past 6 SID(s)'
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                if value == 'wireshark':
                    with self.assertRaisesRegex(self.ProtocolError, f'^{re.escape(refused)}$'):
                        IPv6_Route(raw, len(raw), extension=True)
                    continue
                with collect_protocol_warnings() as caught:
                    IPv6_Route.from_data(IPv6_Route(raw, len(raw), extension=True).info)
                self.assertEqual(caught, [])

    def test_an_rpl_rebuild_without_its_length_is_refused_under_scapy_alone(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        raw = bytes.fromhex('3b03030101900000') + bytes(range(1, 9))
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings():
                data = {key: item for key, item in IPv6_Route(raw, len(raw)).info.to_dict().items()
                        if key != 'length'}
                if value == 'scapy':
                    with self.assertRaisesRegex(self.ProtocolError, 'needs its length'):
                        IPv6_Route.from_data(data)
                else:
                    self.assertEqual(IPv6_Route.from_data(data).data[2:], raw[2:])

    def test_an_ipv4_route_pointer_is_read_silently_by_dpkt_and_scapy(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        option = bytes([7, 11, 3, 10, 0, 0, 1, 10, 0, 0, 2])
        payload = wire.udp(b'4198')
        header = bytearray(bytes([0x48, 0, 0, 32 + len(payload)]) + b'\x41\x98\x00\x00' + bytes([64, 17, 0, 0])
                           + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + option + b'\x00')
        header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
        raw = bytes(header) + payload
        warned = 'IPv4: [OptNo 7] invalid format: pointer too small: 3'
        for value in ENGINES:
            accepted = value in ('dpkt', 'scapy')
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = IPv4(raw, len(raw))
                    self.assertEqual(IPv4.from_data(layer.info).data, raw)
                self.assertEqual(caught, [] if accepted else [warned, warned])
                if accepted:
                    with collect_protocol_warnings() as caught:
                        IPv4.from_fields(src='192.0.2.1', dst='192.0.2.2', options=[option])
                    self.assertEqual(caught, [])
                else:
                    with self.assertRaisesRegex(self.ProtocolError, re.escape(warned)):
                        IPv4.from_fields(src='192.0.2.1', dst='192.0.2.2', options=[option])


def ipv4_header(options: bytes = b'', total: Optional[int] = None, payload: bytes = b'') -> bytes:
    """An IPv4 datagram to 192.0.2.2 carrying ``options``, its Total Length ``total`` if given."""
    options += b'\x00' * (-len(options) % 4)
    ihl = 5 + len(options) // 4
    length = ihl * 4 + len(payload) if total is None else total
    header = bytearray(bytes([0x40 | ihl, 0]) + length.to_bytes(2, 'big') + b'\x41\x98\x00\x00'
                       + bytes([64, 17, 0, 0]) + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + options)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + payload


#: Two route option slots.
SLOTS = bytes([10, 0, 0, 1, 10, 0, 0, 2])
#: An IPv6 address.
ADDR = bytes(range(16))


def brr(hdrlen: int, options: str) -> bytes:
    """A Mobility Header Binding Refresh Request, next header 59, of ``hdrlen`` carrying ``options``."""
    return bytes.fromhex(f'3b{hdrlen:02x}0000' '0000' '0000' + options)


def cga(count: int, key: bytes) -> bytes:
    """A Binding Refresh Request of one CGA parameter, of Collision Count ``count`` and Public Key ``key``."""
    pad = -(10 + 25 + len(key)) % 8
    padding = '00' if pad == 1 else f'01{pad - 2:02x}' + '00' * (pad - 2) if pad else ''
    return brr((10 + 25 + len(key) + pad) // 8 - 1, f'0c{25 + len(key):02x}' + '00' * 16 + '0000000000000001'
               + f'{count:02x}' + key.hex() + padding)


#: Each call site and the key it reads: the module importing the table, the table,
#: the key, the layer to parse, its octets, and the start of what the site reports.
KEYS = (
    ('ipv4.protocol', 'MIMIC_RULES', 'trailer', 'ipv4.protocol.IPv4',
     lambda: ipv4_header(total=10, payload=wire.udp(b'4198')), 'IPv4: Total Length 10'),
    ('ipv4.protocol', 'MIMIC_RULES', 'tso', 'ipv4.protocol.IPv4',
     lambda: ipv4_header(total=0, payload=wire.udp(b'4198')), 'IPv4: Total Length 0'),
    ('ipv4.protocol', 'MIMIC_RULES', 'route_pointer', 'ipv4.protocol.IPv4',
     lambda: ipv4_header(bytes([7, 11, 3]) + SLOTS), 'IPv4: [OptNo 7] invalid format: pointer too small'),
    ('ipv4.protocol', 'MIMIC_RULES', 'route_boundary', 'ipv4.protocol.IPv4',
     lambda: ipv4_header(bytes([131, 11, 6]) + SLOTS), 'IPv4: [OptNo 131] pointer misses'),
    ('ipv4.protocol', 'MIMIC_RULES', 'ts_pointer', 'ipv4.protocol.IPv4',
     lambda: ipv4_header(bytes([68, 12, 1, 0]) + bytes(8)), 'IPv4: [OptNo 68] invalid format: pointer too small'),
    ('ipv4.protocol', 'MIMIC_RULES', 'ts_boundary', 'ipv4.protocol.IPv4',
     lambda: ipv4_header(bytes([68, 12, 6, 0]) + bytes(8)), 'IPv4: [OptNo 68] pointer misses'),
    ('ipv6.protocol', 'MIMIC_RULES', 'jumbogram', 'ipv6.protocol.IPv6',
     lambda: (bytes.fromhex('60000000') + b'\x00\x00' + bytes([0, 64]) + bytes(range(32))
              + bytes([17, 0, 1, 4, 0, 0, 0, 0]) + wire.udp(b'4198')), 'IPv6: Payload Length 0 and'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'rt0_length', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 1, 0, 0, 0, 0, 0, 0]) + ADDR[:8], 'IPv6-Route: [TypeNo 0] invalid format: Hdr Ext Len'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'rt0_seg_left', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 2, 0, 3, 0, 0, 0, 0]) + ADDR, 'IPv6-Route: [TypeNo 0] invalid format: Segments Left'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'type2_length', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 3, 2, 1, 0, 0, 0, 0]) + ADDR + ADDR[:8], 'IPv6-Route: [TypeNo 2] invalid format: Hdr Ext Len'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'type2_seg_left', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 2, 2, 2, 0, 0, 0, 0]) + ADDR, 'IPv6-Route: [TypeNo 2] invalid format: Segments Left'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'rpl_pad', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 2, 3, 1, 0x00, 0x30, 0, 0]) + ADDR, 'IPv6-Route: [TypeNo 3] invalid format: Pad'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'rpl_length', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 3, 3, 1, 0x00, 0x00, 0, 0]) + ADDR + ADDR[:8], 'IPv6-Route: [TypeNo 3] invalid format: Hdr'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'rpl_seg_left', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 2, 3, 5, 0x00, 0x00, 0, 0]) + ADDR, 'IPv6-Route: [TypeNo 3] invalid format: Segments'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'srh_seg_left', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 2, 4, 3, 0, 0, 0, 0]) + ADDR, 'IPv6-Route: [TypeNo 4] invalid format: Segments Left'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'srh_flags', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 2, 4, 0, 0, 0x7F, 0, 0]) + ADDR, 'IPv6-Route: [TypeNo 4] invalid format: unassigned'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'crh_seg_left', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 1, 5, 7, 0, 0, 0, 0]) + bytes(range(8)), 'IPv6-Route: [TypeNo 5] invalid format: Segments'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'pad_tlv', 'ipv6_route.protocol.IPv6_Route',
     lambda: bytes([59, 3, 4, 0, 0, 0, 0, 0]) + ADDR + bytes([4, 6]) + b'\x01' * 6, 'IPv6-Route: [TLVNo 4]'),
    ('ipv6_route.protocol', 'MIMIC_RULES', 'hmac_tlv', 'ipv6_route.protocol.IPv6_Route',
     lambda: (bytes([59, 7, 4, 0, 0, 0, 0, 0]) + ADDR + bytes([5, 38, 0x12, 0x34]) + (1).to_bytes(4, 'big')
              + bytes(32) + bytes([4, 0])), 'IPv6-Route: [TLVNo 5] invalid format: RESERVED'),
    ('hopopt.protocol', 'MIMIC_RULES', 'tid_len', 'hopopt.protocol.HOPOPT',
     lambda: bytes([59, 0, 8, 4, 0x02, 0x01, 0x02, 0x03]), 'HOPOPT: [OptNo 8] invalid TaggerID length'),
    ('ipv6_opts.protocol', 'MIMIC_RULES', 'tid_len', 'ipv6_opts.protocol.IPv6_Opts',
     lambda: bytes([59, 0, 8, 4, 0x02, 0x01, 0x02, 0x03]), 'IPv6-Opts: [OptNo 8] invalid TaggerID length'),
    ('mh.protocol', 'MIMIC_RULES', 'lla_code', 'mh.protocol.MH',
     lambda: brr(2, '070703001122334455' '01050000000000'), 'MH: [Opt 7] Option-Code: 3 is not 2 (MN)'),
    ('mh.protocol', 'MIMIC_RULES', 'cga_collision_count', 'mh.protocol.MH',
     lambda: cga(3, spki_key()), 'MH: [Opt 12] Collision Count: 3 is not 0, 1 or 2'),
    ('mh.protocol', 'MIMIC_RULES', 'cga_public_key', 'mh.protocol.MH',
     lambda: cga(0, b'\x04' + spki_key()[1:]), 'MH: [Opt 12] invalid public key: not one DER SEQUENCE'),
    ('mh.protocol', 'MIMIC_RULES', 'cga_public_key', 'mh.protocol.MH',
     lambda: cga(0, bytes.fromhex('3003020100')), 'MH: [Opt 12] invalid public key: not a SubjectPublicKeyInfo'),
    ('mh.protocol', 'MIMIC_RULES', 'ipv4_hoa_prefix_zero', 'mh.protocol.MH',
     lambda: brr(1, '1d060000c0000201'), 'MH: [Opt 29] Prefix-len: 0 is invalid'),
    ('mh.protocol', 'MIMIC_RULES', 'ipv4_hoa_prefix_length', 'mh.protocol.MH',
     lambda: brr(1, f'1d06{33 << 10:04x}c0000201'), 'MH: [Opt 29] Prefix-len: 33 exceeds 32'),
    ('mh.protocol', 'MIMIC_RULES', 'ipv6_ap_prefix_length', 'mh.protocol.MH',
     lambda: brr(3, '22120281' + ADDR.hex() + '01020000'), 'MH: [Opt 34] Prefix Length: 129 exceeds 128'),
    ('mh.protocol', 'MIMIC_RULES', 'redirect_flags', 'mh.protocol.MH',
     lambda: brr(1, '2f020000' '01020000'), 'MH: [Opt 47] K and N flags: both clear'),
    ('mh.protocol', 'MIMIC_RULES', 'closed', 'mh.protocol.MH',
     lambda: bytes.fromhex('3b010900' '0000' '0280' '1234' '000a' '0102' '0000'),
     'MH: status: 2 is no FastBindingAcknowledgmentStatus'),
)


class KeyTests(unittest.TestCase):
    """Each call site reads its own key: a table holding that key alone decides the site."""

    def test_each_site_reads_its_key(self) -> None:
        from unittest import mock

        from pcapkit.utilities.conformance import Rule, RuleSet
        from pcapkit.utilities.exceptions import ProtocolError

        for module, name, key, layer, octets, reported in KEYS:
            path, _, cls_name = layer.rpartition('.')
            cls = getattr(importlib.import_module(f'pcapkit.protocols.internet.{path}'), cls_name)
            target = f'pcapkit.protocols.internet.{module}.{name}'
            raw = octets()
            kwargs = {'extension': True} if cls_name in ('IPv6_Route', 'HOPOPT', 'IPv6_Opts') else {}
            # NOTE: The table's other sites are declared empty, so none of them gives a verdict.
            original = getattr(importlib.import_module(f'pcapkit.protocols.internet.{module}'), name)
            others = ({rule.site for rule in original} | set(original._empty)) - {key}  # pylint: disable=protected-access
            for table, silent in ((RuleSet(Rule(key, 'dpkt', 'accept'), empty=others), True),
                                  (RuleSet(empty={key, *others}), False)):
                with self.subTest(key=key, module=module, table=table):
                    refused = []  # type: list[str]
                    with mimic('dpkt'), mock.patch(target, table), collect_protocol_warnings() as caught:
                        try:
                            cls(raw, len(raw), **kwargs)
                        except ProtocolError as error:
                            refused.append(str(error))
                    hit = [message for message in caught + refused if message.startswith(reported)]
                    self.assertEqual(not hit, silent, caught + refused)

if __name__ == '__main__':
    unittest.main()
