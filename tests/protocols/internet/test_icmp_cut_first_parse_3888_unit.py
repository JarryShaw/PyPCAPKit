# -*- coding: utf-8 -*-
"""A cut ICMP message warns on its first parse of nothing the cut hides. C.f. #3888.

A cut is a short read (#2880). A HAAD Reply cut past its last whole Home Agent Address reads
its body as whole within the octets captured, so only the ICMPv6 header records the cut, which
``ICMP._cut_short`` reads now. A Router Advertisement asked ``cut_on_its_own`` whether the cut
left its Num Addrs or Addr Entry Size as zero, which tells only on its own, and asks
``_cut_short`` now. Each message is cut at every octet past the ICMP header and whole, behind
IP, under each ``PCAPKIT_MIMIC`` value: its parse warns of what the octets kept break, and its
rebuilds, of the layer alone and of the frame, warn as it does and read the same.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Callable, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: What a parse keeps as ``Raw``, in place of the warnings it issues.
RAW = 'Raw'

#: A HAAD Reply (RFC 6275 section 6.6) of one Home Agent Address and 3 octets past it.
HAAD = bytes([145, 0, 0, 0, 0, 1, 0, 0]) + bytes.fromhex('20010db8') + bytes(12) + bytes.fromhex('aabbcc')
#: A Router Advertisement (RFC 1256 section 3) of one entry of 2 words.
RA = bytes([9, 0, 0, 0, 1, 2, 0, 30]) + bytes([192, 0, 2, 9]) + bytes(4)
#: A Router Advertisement of no address and an entry size of 1 word, which RFC 1256 section 5.2
#: rules out.
RA_ZERO = bytes([9, 0, 0, 0, 0, 1, 0, 30]) + bytes(4)


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 64])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def ipv4(payload: bytes, length: int) -> bytes:
    """An IPv4 header carrying ICMP and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('4500') + (20 + length).to_bytes(2, 'big')
            + bytes.fromhex('0000' '4000' '40' '01' '0000' '0a000001' '0a000002') + payload)


class CutFirstParseTests(unittest.TestCase):
    """Each message behind IP, cut at every octet past its header or whole, parsed and rebuilt."""

    def departure(self, version: int, part: bytes, length: int, expected: 'str | list[str]') -> 'Optional[str]':
        """How ``part`` behind IP declaring ``length`` octets departs from ``expected``, or :data:`None`.

        ``expected`` is :data:`RAW` or what its parse warns. The frame rebuilds byte-exactly to
        the same data model, and so does the layer alone, each warning what the parse warned.

        """
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        ip, octets = (IPv6, ipv6(part, length)) if version == 6 else (IPv4, ipv4(part, length))
        with collect_protocol_warnings() as parsed:
            packet = ip(io.BytesIO(octets), len(octets))  # type: ignore[call-arg]
        layer = packet.payload
        if isinstance(layer, Raw) is not (expected == RAW):
            return f'read as {type(layer).__name__}'
        if parsed != ([] if expected == RAW else expected):
            return f'parse warned {parsed}'
        try:
            with collect_protocol_warnings() as rebuilt:
                again = ip.from_data(packet.info)
            with collect_protocol_warnings() as alone:
                itself = layer if expected == RAW else type(layer).from_data(layer.info)
        except ProtocolError as error:
            return f'rebuild raised {error}'
        if (bytes(again), again.info, itself.info) != (octets, packet.info, layer.info):
            return 'rebuilt differently'
        if rebuilt != parsed:
            return f'frame rebuild warned {rebuilt}, its parse {parsed}'
        if alone != parsed:
            return f'rebuild of the layer alone warned {alone}, its parse {parsed}'
        return None

    def sweep(self, version: int, packet: bytes, expect: 'Callable[[int, Optional[str]], str | list[str]]') -> None:
        """Cut ``packet`` at every octet past the ICMP header and whole, ``expect`` giving each cut's outcome."""
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                departures = {cut: self.departure(version, packet[:cut], len(packet), expect(cut, value))
                              for cut in range(4, len(packet) + 1)}
                self.assertEqual({cut: how for cut, how in departures.items() if how is not None}, {})

    def test_haad_reply(self) -> None:
        # The octets past the whole addresses break the format, which a cut hides: whole, a parse warns of them,
        # wireshark refusing and scapy reading them silently. Scapy 2.8.0 reads a message cut inside the fixed
        # part as ``Raw`` (#3751).
        stray = 'ICMPv6: [TypeNo 145] invalid format: 3 octet(s) past the whole Home Agent Addresses'

        def expect(cut: int, value: 'Optional[str]') -> 'str | list[str]':
            if cut < len(HAAD):
                return RAW if value == 'scapy' and cut < 8 else []
            if value == 'wireshark':
                return RAW
            return [] if value == 'scapy' else [stray]

        self.sweep(6, HAAD, expect)

    def test_router_advertisement(self) -> None:
        # Well formed, so neither a cut inside its Num Addrs and Addr Entry Size nor any other warns.
        self.sweep(4, RA, lambda cut, value: [])

    def test_router_advertisement_of_no_address(self) -> None:
        # Its Num Addrs and Addr Entry Size break RFC 1256 section 5.2, which wireshark reads silently: a parse
        # warns of each it reads, and of none the cut hides, Num Addrs the first octet past the ICMP header.
        read = ['ICMPv4: [TypeNo 9] invalid number of addresses: 0',
                'ICMPv4: [TypeNo 9] invalid address entry size: 1, short of 2 words']
        self.sweep(4, RA_ZERO, lambda cut, value: [] if value == 'wireshark' else read[:cut - 4])


if __name__ == '__main__':
    unittest.main()
