# -*- coding: utf-8 -*-
"""A Hop-by-Hop Options header anywhere but right after the IPv6 header warns.

GitHub issue #3975. RFC 8200 section 4.1 allows the Hop-by-Hop Options header only
immediately after an IPv6 header. As ruled on #3234, a parse warns and reads on, a
rebuild warns and gives the octets back, and a construction is refused: behind IPv4
(Protocol 0) by IPv4, and behind another extension header by IPv6, which walks it.

Under ``PCAPKIT_MIMIC``: ``wireshark`` is as unset, as ``dissect_opts`` in
``epan/dissectors/packet-ipv6.c`` flags ``ei_ipv6_hopopts_not_first`` and reads on;
``dpkt`` and ``scapy`` read one behind another extension header silently, and are as
unset behind IPv4, where neither reads a Hop-by-Hop Options header.

Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest
import warnings

from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.internet.ipv6.protocol import IPv6
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import ProtocolWarning
from tests._support import mimic

#: Test tier (#1958): one protocol's placement under a process variable, pure Python.
__tier__ = 'LATEST'

#: A Hop-by-Hop Options header: No Next Header, one PadN.
HOPOPT = bytes([59, 0, 1, 4, 0, 0, 0, 0])
#: A Destination Options header naming a Hop-by-Hop Options header next.
DSTOPT = bytes([0, 0, 1, 4, 0, 0, 0, 0])

#: What the walk and the carrier report, led by the reporting layer's alias.
CARRIER = 'IPv4: Hop-by-Hop Options header follows IPv4'
WALKED = 'IPv6: Hop-by-Hop Options header follows IPv6-Opts'


def ipv4(payload: bytes, total: 'int | None' = None) -> bytes:
    """An IPv4 packet of Protocol 0 around ``payload``, of Total Length ``total`` if given."""
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload) if total is None else total, 1, 0, 64, 0, 0,
                       bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])) + payload


def ipv6(next_: int, payload: bytes) -> bytes:
    """An IPv6 packet of Next Header ``next_`` around ``payload``."""
    return (struct.pack('!IHBB', 6 << 28, len(payload), next_, 64)
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def placement(caught: list[warnings.WarningMessage]) -> list[str]:
    """The placement warnings among ``caught``."""
    return [str(item.message) for item in caught
            if issubclass(item.category, ProtocolWarning) and 'Hop-by-Hop Options header follows' in str(item.message)]


class TestHOPOPTPlacement(unittest.TestCase):
    """RFC 8200 s4.1 placement, on a parse, a rebuild and a construction."""

    #: (name, class, frame, message, accepted by dpkt and scapy)
    CASES = (
        ('ipv4', IPv4, ipv4(HOPOPT), CARRIER, False),
        ('extension', IPv6, ipv6(60, DSTOPT + HOPOPT), WALKED, True),
    )

    def parse(self, cls: type, frame: bytes) -> tuple[str, list[str], bytes]:
        """The chain, the placement warnings and the rebuilt octets of ``frame``."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            packet = cls(frame)
            chain = str(packet.protochain)
            rebuilt = bytes(cls.from_data(packet.info))
        return chain, placement(caught), rebuilt

    def test_misplaced_warns_and_reads_on(self) -> None:
        """A parse and a rebuild warn once each, read on and round-trip."""
        for name, cls, frame, message, accepted in self.CASES:
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                silent = accepted and value in ('dpkt', 'scapy')
                with self.subTest(case=name, mimic=value), mimic(value):
                    chain, caught, rebuilt = self.parse(cls, frame)
                    self.assertTrue(chain.endswith(':HOPOPT'), chain)
                    self.assertEqual(rebuilt, frame)
                    if silent:
                        self.assertEqual(caught, [])
                    else:
                        self.assertEqual(len(caught), 2, caught)
                        for text in caught:
                            self.assertTrue(text.startswith(message), text)

    def test_misplaced_construction_refused(self) -> None:
        """A construction is refused, unless the engine reads it silently."""
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(case='ipv4', mimic=value), mimic(value):
                with self.assertRaisesRegex(ProtocolError, CARRIER):
                    IPv4.from_fields(src='192.0.2.1', dst='192.0.2.2', protocol=0, payload=HOPOPT)
            with self.subTest(case='extension', mimic=value), mimic(value), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                if value in ('dpkt', 'scapy'):
                    packet = IPv6.from_fields(src='::1', dst='::2', next=60, payload=DSTOPT + HOPOPT)
                    self.assertTrue(str(packet.protochain).endswith(':HOPOPT'))
                else:
                    with self.assertRaisesRegex(ProtocolError, WALKED):
                        IPv6.from_fields(src='::1', dst='::2', next=60, payload=DSTOPT + HOPOPT)

    def test_first_header_silent(self) -> None:
        """Right after the IPv6 header it is read and built silently."""
        frame = ipv6(0, HOPOPT)
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                chain, caught, rebuilt = self.parse(IPv6, frame)
                self.assertEqual(chain, 'IPv6:HOPOPT')
                self.assertEqual(caught, [])
                self.assertEqual(rebuilt, frame)
                with warnings.catch_warnings(record=True) as built:
                    warnings.simplefilter('always')
                    IPv6.from_fields(src='::1', dst='::2', next=0, payload=HOPOPT)
                self.assertEqual(placement(built), [])

    def cut(self, frame: bytes) -> list[str]:
        """The placement warnings of ``frame`` parsed on its own, its end a cut."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            IPv4(frame)
        return placement(caught)

    def test_a_protocol_the_cut_left_is_silent(self) -> None:
        """A Protocol the cut left as zero is not read, so it names no HOPOPT."""
        frame = ipv4(HOPOPT)
        for length in (2, 9):
            with self.subTest(cut=length):
                self.assertEqual(self.cut(frame[:length]), [])

    def test_a_cut_past_the_protocol_warns(self) -> None:
        """A cut in the payload leaves the Protocol read, so it still warns."""
        frame = ipv4(HOPOPT + HOPOPT, total=36)
        for length in (21, 24, 28):
            with self.subTest(cut=length):
                caught = self.cut(frame[:length])
                self.assertTrue(caught)
                for text in caught:
                    self.assertTrue(text.startswith(CARRIER), text)

    def test_ipx_packet_type_zero_silent(self) -> None:
        """IPX's Packet Type 0 is no IP protocol number, so it names no HOPOPT."""
        from pcapkit.protocols.internet.ipx.protocol import IPX

        frame = struct.pack('!HHBB', 0xFFFF, 30 + len(HOPOPT), 0, 0) + bytes(24) + HOPOPT
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                packet = IPX(frame)
                self.assertEqual(packet.info.type, 0)
                self.assertNotIn('HOPOPT', str(packet.protochain))
                self.assertEqual(IPX.from_data(packet.info).data, frame)
            self.assertEqual(placement(caught), [])


if __name__ == '__main__':
    unittest.main()
