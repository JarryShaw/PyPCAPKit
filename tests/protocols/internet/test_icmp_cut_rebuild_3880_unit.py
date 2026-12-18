# -*- coding: utf-8 -*-
"""An ICMP message the capture cut rebuilds as captured behind IP. C.f. #3880.

A frame rebuild makes each layer from its data model, so a cut ICMP message is read from a
header holding zeros past the octets captured, which records the cut on the layer alone
(``Protocol.from_data``). ``ICMP._cut_short`` read only the body's record and the frame's
lengths, so a reader asking it whether to decode its body decoded the zero fill, and the
rebuild raised where that was malformed; it reads the layer's record too now, so the
rebuild reads the message as its parse did (#2880). The Node Information Query is #3875's
instance, tested with its reader.

Each message is malformed past the octets kept and so is ``Raw`` whole, but for the error
messages: they are well formed, and their zero fill reads as an RFC 4884 extension object
of Length zero. Each is cut at every octet past the ICMP header, behind IP, under each
``PCAPKIT_MIMIC`` value.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'


def report(ordinal: int) -> bytes:
    """A Match Report (RFC 2894 section 3.3) of 2001:db8::/64 on interface ``ordinal``."""
    return bytes([0, 0, ordinal, 64]) + ordinal.to_bytes(4, 'big') + bytes.fromhex('20010db8') + bytes(12)


#: An RFC 4884 extension structure after a 128-octet datagram: version 2, one 8-octet object.
EXTENDED = bytes(128) + bytes.fromhex('20000000' '0008c801' '00000000')
#: An extension structure whose object's Length, 16, runs past the 8 octets left.
OVERRUN = bytes.fromhex('20000000' '0010' '0201' '00000000')
#: A discovery extension whose Length, 8, runs past the 3 octets left.
LOOSE = bytes.fromhex('01' '08' 'ab')

#: Each message: the IP version, the message, and whether it is ``Raw`` whole.
MESSAGES = {
    # a Result ending inside its second Match Report
    'ICMPv6 Router Renumbering Result': (6, bytes([138, 1]) + bytes(14) + report(1) + report(2)[:10], True),
    # a Prefix Control Operation of 3 units, 24 octets, in 20
    'ICMPv6 Router Renumbering Command': (6, bytes([138, 0]) + bytes(14) + bytes([1, 3, 1, 64, 0, 128]) + bytes(14),
                                          True),
    'ICMPv6 Destination Unreachable': (6, bytes([1, 0, 0, 0, 16, 0, 0, 0]) + EXTENDED, False),
    'ICMPv6 Time Exceeded': (6, bytes([3, 0, 0, 0, 16, 0, 0, 0]) + EXTENDED, False),
    # a CXTP message of 40 octets in 20
    'ICMPv6 Experimental Mobility': (6, bytes([150, 0, 0, 0, 1, 0, 0, 0]) + bytes.fromhex('21000028') + bytes(16),
                                     True),
    # two locators in 12 octets
    'ICMPv6 ILNPv6 Locator Update': (6, bytes([156, 0, 0, 0, 2, 0, 0, 0]) + bytes(12), True),
    # an MPL Seed Info of a 10-octet bitmap in 6 octets
    'ICMPv6 MPL Control Message': (6, bytes([159, 0, 0, 0, 0, 10 << 2]) + bytes(4), True),
    'ICMPv6 Extended Echo Request': (6, bytes([160, 0, 0, 0, 0, 1, 1, 1]) + OVERRUN, True),
    'ICMP Destination Unreachable': (4, bytes([3, 0, 0, 0, 0, 32, 0, 0]) + EXTENDED, False),
    'ICMP Time Exceeded': (4, bytes([11, 0, 0, 0, 0, 32, 0, 0]) + EXTENDED, False),
    'ICMP Parameter Problem': (4, bytes([12, 0, 0, 0, 0, 32, 0, 0]) + EXTENDED, False),
    'ICMP Experimental Mobility': (4, bytes([41, 0, 0, 0, 1, 0, 0, 0]) + bytes.fromhex('21000028') + bytes(16), True),
    'ICMP Extended Echo Request': (4, bytes([42, 0, 0, 0, 0, 1, 1, 1]) + OVERRUN, True),
    # two entries of two words in 8 octets
    'ICMP Router Advertisement': (4, bytes([9, 0, 0, 0, 2, 2, 0, 30]) + bytes(8), True),
    'ICMP Where-Are-You': (4, bytes([33, 0, 0, 0]) + bytes(4) + LOOSE, True),
    'ICMP I-Am-Here': (4, bytes([34, 0, 0, 0, 0, 1, 0, 30]) + LOOSE, True),
    'ICMP Mobile Registration Request': (4, bytes([35, 0, 0, 0, 0, 0, 0, 30]) + bytes(40) + LOOSE, True),
    'ICMP Mobile Registration Reply': (4, bytes([36, 0, 0, 0, 0, 0, 0, 30]) + bytes(8) + LOOSE, True),
    # a 9-octet label in 3
    'ICMP Domain Name Reply': (4, bytes([38, 0, 0, 0, 0, 1, 0, 1]) + bytes(4) + bytes.fromhex('09') + b'abc', True),
    # a list of 16 Kij algorithms in 2 octets
    'ICMP SKIP': (4, bytes([39, 0, 0, 0, 16, 0, 0, 0]) + bytes([5, 1]), True),
}


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 64])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def ipv4(payload: bytes, length: int) -> bytes:
    """An IPv4 header carrying ICMP and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('4500') + (20 + length).to_bytes(2, 'big')
            + bytes.fromhex('0000' '4000' '40' '01' '0000' '0a000001' '0a000002') + payload)


class CutRebuildTests(unittest.TestCase):
    """Each message behind IP, cut at every octet past its header or whole, and its frame rebuilt."""

    def departure(self, version: int, part: bytes, length: int, raw: bool) -> 'Optional[str]':
        """How ``part`` behind IP declaring ``length`` octets departs from its capture, or :data:`None`.

        Cut, it is a short read, so not ``Raw``; whole, it is ``Raw`` if ``raw``. Its frame
        rebuilds byte-exactly to the same data model, warning what its parse warned.

        """
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        ip, octets = (IPv6, ipv6(part, length)) if version == 6 else (IPv4, ipv4(part, length))
        with collect_protocol_warnings() as parsed:
            packet = ip(io.BytesIO(octets), len(octets))  # type: ignore[call-arg]
        if isinstance(packet.payload, Raw) is not (raw and len(part) == length):
            return f'read as {type(packet.payload).__name__}'
        try:
            with collect_protocol_warnings() as rebuilt:
                again = ip.from_data(packet.info)
        except ProtocolError as error:
            return f'rebuild raised {error}'
        if (bytes(again), again.info) != (octets, packet.info):
            return 'rebuilt differently'
        if rebuilt != parsed:
            return f'rebuild warned {rebuilt}, its parse {parsed}'
        return None

    def test_a_cut_message_rebuilds_as_captured(self) -> None:
        for name, (version, packet, raw) in MESSAGES.items():
            for value in VALUES:
                with self.subTest(message=name, mimic=value), mimic(value):
                    departures = {cut: self.departure(version, packet[:cut], len(packet), raw)
                                  for cut in range(4, len(packet) + 1)}
                    self.assertEqual({cut: how for cut, how in departures.items() if how is not None}, {})


if __name__ == '__main__':
    unittest.main()
