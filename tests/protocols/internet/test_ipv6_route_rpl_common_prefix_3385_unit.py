# -*- coding: utf-8 -*-
"""An RPL Source Route header compresses its addresses with no deprecated call (#3385).

:meth:`IPv6_Route._make_data_type_rpl
<pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_rpl>` took the
prefix ``CmprI`` and ``CmprE`` elide from :func:`os.path.commonprefix`, which Python 3.15
deprecates, so building a Type 3 header warned there. The prefix it computes instead is the
stdlib's wherever that is not deprecated, and the octets built are those RFC 6554, section 3,
gives and :mod:`pcapkit` built before.

Every case builds its own octets in memory and reads no capture.

"""

import ipaddress
import os.path
import random
import sys
import unittest
import warnings
from unittest import mock

from tests._support import reimport_once_per_class

#: Test tier (#1958): a stdlib deprecation that differs by interpreter version.
__tier__ = 'ALL'


def addr(text: str) -> ipaddress.IPv6Address:
    """The IPv6 address ``text`` names."""
    return ipaddress.IPv6Address(text)


#: Named cases, as ``(dst, ip)``.
CASES = {
    'single address': (addr('2001:db8::1'), [addr('2001:db8::2')]),
    'identical, alone': (addr('2001:db8::1'), [addr('2001:db8::1')]),
    'identical': (addr('2001:db8::1'), [addr('2001:db8::1')] * 3),
    'full octets': (addr('2001:db8:aa:bb:cc:dd:ee:ff'),
                    [addr('2001:db8:aa:bb:100::1'), addr('2001:db8:aa:bb:200::2')]),
    'nibbles': (addr('2001:db8::1'), [addr('2001:db9::1'), addr('2001:dbf::2')]),
    'last nibble': (addr('2001:db8::1:1'), [addr('2001:db8::1:2'), addr('2001:db8::1:3')]),
    'nothing shared': (addr('2001:db8::1'), [addr('3001::1'), addr('fe80::1')]),
    'least shared wins': (addr('2001:db8:aa::9'),
                          [addr('2001:db8:aa::1'), addr('2001:db8:bb::1'), addr('2001:db8:aa::2')]),
    'not sorted': (addr('8000::1'), [addr('ff00::1'), addr('0100::1'), addr('8000::2')]),
    'every form': (addr('2001:db8::1'), ['2001:db8::2', 0x2001_0db8_0000_0000_0000_0000_0000_0003,
                                         addr('2001:db8::4').packed, addr('2001:db8:1::5')]),
    'packed last': (addr('2001:db8::1'), [addr('2001:db8::2'), addr('2001:db8:1::3').packed]),
}

#: What each named case builds, as :mod:`pcapkit` built it with :func:`os.path.commonprefix`.
BUILT = {
    'single address': '3b0103010f7000000200000000000000',
    'identical, alone': '3b0103010f7000000100000000000000',
    'identical': '3b010303ff5000000101010000000000',
    'full octets': '3b0203028800000001000000000000010200000000000002',
    'nibbles': '3b04030233600000b9000000000000000000000001bf000000000000000000000002000000000000',
    'last nibble': '3b010302ff6000000203000000000000',
    'nothing shared': '3b0403020000000030010000000000000000000000000001fe800000000000000000000000000001',
    'least shared wins': '3b0303035f100000aa00000000000000000001bb000000000000000000010200',
    'not sorted': '3b0503030f700000ff000000000000000000000000000001010000000000000000000000000000010200000000000000',
    'every form': '3b020304f520000002030401000000000000000000050000',
    'packed last': '3b020302f540000002010000000000000000000300000000',
}


def octets_of(rng: random.Random, count: int) -> bytes:
    """``count`` seeded octets; :meth:`random.Random.randbytes` is new in Python 3.9."""
    return bytes(rng.getrandbits(8) for _ in range(count))


def shared(*octets: bytes) -> int:
    """How many leading octets every item of ``octets`` shares."""
    count = 0
    for column in zip(*octets):
        if len(set(column)) > 1:
            break
        count += 1
    return count


def packed(item: 'ipaddress.IPv6Address | str | int | bytes') -> bytes:
    """``item`` packed."""
    return item if isinstance(item, bytes) else ipaddress.IPv6Address(item).packed


def expected(dst: ipaddress.IPv6Address, ip: list) -> bytes:
    """The header RFC 6554, section 3, gives for ``ip`` towards ``dst``, next header 59."""
    items = [packed(item) for item in ip]
    cmpr_i = min(shared(dst.packed, *items[:-1]), 15) if len(items) > 1 else 0
    cmpr_e = min(shared(dst.packed, items[-1]), 15)
    area = (len(items) - 1) * (16 - cmpr_i) + (16 - cmpr_e)
    pad = (-area) % 8
    body = b''.join(item[cmpr_i:] for item in items[:-1]) + items[-1][cmpr_e:]
    return bytes([59, (area + pad) // 8, 3, len(items), (cmpr_i << 4) | cmpr_e, pad << 4, 0, 0]) + body + bytes(pad)


def swept() -> 'list[tuple[ipaddress.IPv6Address, list[ipaddress.IPv6Address]]]':
    """Seeded address lists sharing every whole-octet and half-octet prefix with ``dst``."""
    rng = random.Random(3385)
    cases = []
    for _ in range(400):
        dst = octets_of(rng, 16)
        ip = []
        for _ in range(rng.randint(1, 4)):
            keep = rng.randint(0, 16)
            item = bytearray(dst[:keep] + octets_of(rng, 16 - keep))
            if keep < 16:
                # Differ at ``keep``, in the low nibble alone or in the high one.
                flip = rng.randint(1, 15) << (0 if rng.random() < 0.5 else 4)
                item[keep] = dst[keep] ^ flip
            ip.append(ipaddress.IPv6Address(bytes(item)))
        cases.append((ipaddress.IPv6Address(dst), ip))
    return cases


class TestIPv6RouteRPLCommonPrefix(unittest.TestCase):
    """Pin RPL compression to no deprecated call and to the octets it built."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def build(self, dst: ipaddress.IPv6Address, ip: list) -> bytes:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        return IPv6_Route.from_fields(next=59, type=3, dst=dst, data={'ip': ip}, seg_left=len(ip)).data

    def test_construction_is_silent(self) -> None:
        for name, (dst, ip) in CASES.items():
            with self.subTest(case=name), warnings.catch_warnings():
                warnings.simplefilter('error')
                self.build(dst, ip)

    def test_stdlib_prefix_is_not_called(self) -> None:
        with mock.patch.object(os.path, 'commonprefix', side_effect=AssertionError('os.path.commonprefix')):
            for name, (dst, ip) in CASES.items():
                with self.subTest(case=name):
                    self.build(dst, ip)

    def test_built_octets_are_unchanged(self) -> None:
        self.assertEqual(set(BUILT), set(CASES))
        for name, (dst, ip) in CASES.items():
            with self.subTest(case=name):
                self.assertEqual(self.build(dst, ip).hex(), BUILT[name])
                self.assertEqual(self.build(dst, ip), expected(dst, ip))

    def test_sweep_builds_the_rfc_octets(self) -> None:
        for index, (dst, ip) in enumerate(swept()):
            with self.subTest(case=index):
                self.assertEqual(self.build(dst, ip), expected(dst, ip))

    @unittest.skipIf(sys.version_info >= (3, 15), 'os.path.commonprefix is deprecated from Python 3.15')
    def test_prefix_is_the_stdlib_prefix(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import _common_prefix

        lists = []
        for dst, ip in [*CASES.values(), *swept()]:
            items = [packed(item) for item in ip]
            lists.append([dst.packed, *items[:-1]])
            lists.append([dst.packed, items[-1]])
        # Octets of unequal lengths, as raw ``bytes`` entries may be.
        rng = random.Random(3385)
        for _ in range(400):
            stem = octets_of(rng, rng.randint(0, 8))
            lists.append([stem + octets_of(rng, rng.randint(0, 8)) for _ in range(rng.randint(1, 4))])
        for index, octets in enumerate(lists):
            with self.subTest(case=index, octets=octets):
                self.assertEqual(_common_prefix(octets), os.path.commonprefix(octets))


if __name__ == '__main__':
    unittest.main()
