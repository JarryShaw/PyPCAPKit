# -*- coding: utf-8 -*-
"""An IPv6 rebuild warns once per offending field of its extension headers (GitHub issue #3401).

``IPv6.from_data`` rebuilds each extension header of the chain and then parses the packet
it built, which walks the same headers again. The parse reports what they carry, so each
header's own rebuild inside it is as quiet as a payload's (#2711): the IPv6 rebuild warns
as its parse did, once per offending field, and gives the octets back. The cases are the
Routing, Hop-by-Hop Options, Destination Options and Mobility headers' value rules (#3234)
and the overrun guard of a header read generically, and a field broken in two headers
still warns twice. Every case builds its own octets, so this is the unit tier.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import spki_key
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): one rule of one protocol, case by case.
__tier__ = 'LATEST'

#: An IPv6 address, the RFC 3849 documentation prefix's.
ADDRESS = bytes.fromhex('20010db8000000000000000000000003')


def smf(tid_type: int, tid_len: int, tid: bytes, *, nxt: int = 59) -> bytes:
    """An options header, next header ``nxt``, of one I-DPD ``SMF_DPD`` option, padded."""
    data = bytes([(tid_type << 4) | tid_len]) + tid + b'\x01\x02\x03'
    body = bytes([0x08, len(data)]) + data
    pad = -(2 + len(body)) % 8
    body += b'\x00' if pad == 1 else (bytes([1, pad - 2]) + bytes(pad - 2) if pad else b'')
    return bytes([nxt, (2 + len(body)) // 8 - 1]) + body


def rpl(hdr_ext_len: int, seg_left: int, pad: int, addresses: bytes) -> bytes:
    """An RPL Source Route header, next header 59, of CmprI and CmprE 0."""
    return bytes([59, hdr_ext_len, 3, seg_left, 0, pad << 4, 0, 0]) + addresses


def brr(hdr_ext_len: int, options: str) -> bytes:
    """A Binding Refresh Request, next header 59, of ``hdr_ext_len`` carrying ``options``."""
    return bytes.fromhex(f'3b{hdr_ext_len:02x}0000' '0000' '0000' + options)


def cga_brr(count: int) -> bytes:
    """A Binding Refresh Request of a CGA Parameters option of Collision Count ``count``, padded to 8."""
    key = spki_key()
    pad = -(10 + 25 + len(key)) % 8
    padding = '00' if pad == 1 else f'01{pad - 2:02x}' + '00' * (pad - 2) if pad else ''
    return brr((10 + 25 + len(key) + pad) // 8 - 1, f'0c{25 + len(key):02x}' '086fca5e10b200c99c8ce00164277c08'
               '0000000000000001' f'{count:02x}' + key.hex() + padding)


#: A TaggerID of type IPv4 and TidLen 1, which RFC 6621 section 6.1.1 fixes at 3.
TAGGER = (2, 1, b'\xc0\x00')

#: Each case: the IPv6 Next Header, the extension headers, and what a parse warns of,
#: by message and category name, once per offending field.
CASES = {
    'Source Route, odd Hdr Ext Len': (
        43, bytes([59, 3, 0, 1]) + bytes(4) + ADDRESS + bytes(8),
        [('IPv6-Route: [TypeNo 0] invalid format: Hdr Ext Len 3 is odd', 'ProtocolWarning')]),
    'Source Route, Segments Left past n': (
        43, bytes([59, 2, 0, 2]) + bytes(4) + ADDRESS,
        [('IPv6-Route: [TypeNo 0] invalid format: Segments Left 2, more than 1 address(es)',
          'ProtocolWarning')]),
    'Type 2, Hdr Ext Len 3': (
        43, bytes([59, 3, 2, 1]) + bytes(4) + ADDRESS + bytes(8),
        [('IPv6-Route: [TypeNo 2] invalid format: Hdr Ext Len 3, not 2', 'ProtocolWarning')]),
    'Type 2, Segments Left 2': (
        43, bytes([59, 2, 2, 2]) + bytes(4) + ADDRESS,
        [('IPv6-Route: [TypeNo 2] invalid format: Segments Left 2, not 1', 'ProtocolWarning')]),
    'RPL, Pad beside CmprI and CmprE of 0': (
        43, rpl(3, 1, 8, ADDRESS + bytes(8)),
        [('IPv6-Route: [TypeNo 3] invalid format: Pad 8 with CmprI and CmprE both 0', 'ProtocolWarning')]),
    'RPL, Segments Left past n': (
        43, rpl(2, 3, 0, ADDRESS),
        [('IPv6-Route: [TypeNo 3] invalid format: Segments Left 3, more than 1 address(es)',
          'ProtocolWarning')]),
    'Hop-by-Hop Options, TaggerID length': (
        0, smf(*TAGGER),
        [('HOPOPT: [OptNo 8] invalid TaggerID length: 1 for type IPv4', 'ProtocolWarning')]),
    'Destination Options, TaggerID length': (
        60, smf(*TAGGER),
        [('IPv6-Opts: [OptNo 8] invalid TaggerID length: 1 for type IPv4', 'ProtocolWarning')]),
    'Destination Options twice, TaggerID length in each': (
        60, smf(*TAGGER, nxt=60) + smf(*TAGGER),
        [('IPv6-Opts: [OptNo 8] invalid TaggerID length: 1 for type IPv4', 'ProtocolWarning')] * 2),
    'Hop-by-Hop Options, then Type 2': (
        0, smf(*TAGGER, nxt=43) + bytes([59, 3, 2, 1]) + bytes(4) + ADDRESS + bytes(8),
        [('HOPOPT: [OptNo 8] invalid TaggerID length: 1 for type IPv4', 'ProtocolWarning'),
         ('IPv6-Route: [TypeNo 2] invalid format: Hdr Ext Len 3, not 2', 'ProtocolWarning')]),
    'Mobility, CGA Collision Count': (
        135, cga_brr(3),
        [('MH: [Opt 12] Collision Count: 3 is not 0, 1 or 2', 'ProtocolWarning')]),
    'Mobility, MH-LLA Option-Code': (
        135, brr(2, '0707' '00' '001122334455' '01050000000000'),
        [('MH: [Opt 7] Option-Code: 0 is not 2 (MN)', 'ProtocolWarning')]),
    'Shim6, overrunning the chain': (
        140, bytes([59, 5]) + bytes(6),
        [('IPv6: extension header declares a length of 48 octet(s) with 8 octet(s) left in the '
          'chain; stopping the walk instead of skipping past it', 'SchemaWarning')]),
}


@contextlib.contextmanager
def reported() -> 'Iterator[list[tuple[str, str]]]':
    """Collect what the block warns of, by message and category name."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        found = []  # type: list[tuple[str, str]]
        yield found
    found.extend((str(item.message), item.category.__name__) for item in caught)


class IPv6RebuildWarnsOnceTests(unittest.TestCase):
    """An IPv6 rebuild warns of its extension headers as its parse does, once per field."""

    def parse(self, raw: bytes) -> 'tuple[Any, list[tuple[str, str]]]':
        """``raw`` parsed as IPv6, and what the parse warned of."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        with reported() as parsed:
            ipv6 = IPv6(raw, len(raw))
        return ipv6, parsed

    def test_rebuild_warns_once_per_field(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for name, (nxt, headers, expected) in CASES.items():
            raw = wire.ipv6(headers, nxt=nxt)
            with self.subTest(case=name):
                ipv6, parsed = self.parse(raw)
                self.assertEqual(parsed, expected)
                with reported() as rebuilt:
                    octets = IPv6.from_data(ipv6.info).data
                self.assertEqual(rebuilt, expected)
                self.assertEqual(octets.hex(), raw.hex())

    def test_rebuild_from_to_dict_warns_once_per_field(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for name, (nxt, headers, expected) in CASES.items():
            raw = wire.ipv6(headers, nxt=nxt)
            with self.subTest(case=name):
                ipv6, _ = self.parse(raw)
                with reported() as rebuilt:
                    octets = IPv6.from_data(ipv6.info.to_dict()).data
                self.assertEqual(rebuilt, expected)
                self.assertEqual(octets.hex(), raw.hex())

    def test_each_header_alone_warns_once(self) -> None:
        # the control: a header rebuilt on its own reports what its own parse does
        for name, (nxt, headers, expected) in CASES.items():
            raw = wire.ipv6(headers, nxt=nxt)
            with self.subTest(case=name):
                ipv6, _ = self.parse(raw)
                found = []  # type: list[tuple[str, str]]
                octets = b''
                for _, header in ipv6.extension_headers.items(multi=True):
                    with reported() as rebuilt:
                        octets += type(header).from_data(header.info).data
                    found += rebuilt
                self.assertEqual(found, expected)
                self.assertEqual(octets.hex(), headers.hex())

    def test_the_ipv6_header_still_warns_of_its_own(self) -> None:
        # the control: a Jumbo Payload option beside a non-zero Payload Length is the IPv6
        # header's error (RFC 2675 section 3), warned of once by its parse and its rebuild
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        raw = wire.ipv6(bytes([59, 0, 0xc2, 4]) + (70000).to_bytes(4, 'big'), nxt=0)
        expected = [('IPv6: Jumbo Payload option with a non-zero Payload Length 8', 'ProtocolWarning')]
        ipv6, parsed = self.parse(raw)
        with reported() as rebuilt:
            octets = IPv6.from_data(ipv6.info).data
        self.assertEqual((parsed, rebuilt), (expected, expected))
        self.assertEqual(octets.hex(), raw.hex())


if __name__ == '__main__':
    unittest.main()
