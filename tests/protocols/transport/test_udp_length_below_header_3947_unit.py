# -*- coding: utf-8 -*-
"""A UDP Length below the 8-octet header warns, and a construction is refused.

GitHub issue #3947. RFC 768 counts the header in the Length, so its minimum is 8. As
ruled on #3234, a value rule the parser can read past warns on a parse and reads on,
a rebuild warns and gives the octets back, and a construction is refused. The rest of
the datagram is the payload, kept as ``Raw``, as no Length bounds it. A Length of 0
is a jumbogram's (RFC 2675 section 4) on a datagram over 65,535 octets in an IPv6
packet, which only a Jumbo Payload option sizes so, by the length it declares, so one
the snaplen cut is still one; or in no IP layer, as on construction, but never over
IPv4, directly or behind AH, HIP or an IPv6 extension header. The one a cut left as
zero on a header parsed on its own is the short read's (#2880).

Under ``PCAPKIT_MIMIC``, as tshark 5.0.1 reads the same octets: ``wireshark`` is as
unset, as ``dissect`` in ``epan/dissectors/packet-udp.c`` flags it
``ei_udp_length_bad`` and dissects no payload; ``dpkt`` and ``scapy`` read and build it
silently, as ``UDP.unpack`` and ``UDP.extract_padding`` do.

Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import mimic
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one protocol's Length under a process variable, pure Python.
__tier__ = 'LATEST'

#: The octets after each header.
DATA = b'\xde\xad\xbe\xef\x01\x02\x03\x04'
#: Each Length below the header's 8 octets.
BELOW = (0, 1, 4, 7)
#: An Authentication Header with a 12-octet ICV, then UDP (RFC 4302 section 2).
AH = bytes([17, 4, 0, 0]) + struct.pack('!II', 0x100, 1) + bytes(12)
#: A HIP I1 packet with no parameters, then UDP (RFC 7401 section 5.1).
HIP = bytes([17, 4, 0x01, 0x21, 0, 0, 0, 0]) + wire.IPV6_A + wire.IPV6_B
#: Each IPv6 extension header IPv4 carries, by its protocol number, then UDP: Hop-by-Hop and Destination
#: Options with a PadN, an atomic Fragment, a Type 2 Routing header and a Binding Refresh Request.
EXTENSIONS = {
    'HOPOPT': (0, bytes([17, 0, 1, 4, 0, 0, 0, 0])),
    'IPv6-Frag': (44, bytes([17, 0, 0, 0, 0, 0, 0, 1])),
    'IPv6-Opts': (60, bytes([17, 0, 1, 4, 0, 0, 0, 0])),
    'IPv6-Route': (43, bytes([17, 2, 2, 1, 0, 0, 0, 0]) + wire.IPV6_B),
    'MH': (135, bytes([17, 0, 0, 0, 0, 0, 0, 0])),
}


def datagram(length: int, data: bytes = DATA) -> bytes:
    """A UDP header of Length ``length`` from port 40000 to the discard port, then ``data``."""
    return struct.pack('!HHHH', 40000, 9, length, 0) + data


def jumbogram(payload: bytes, nxt: int = 17) -> bytes:
    """An IPv6 jumbogram declaring 70,000 octets past its header, in a Hop-by-Hop header, then ``payload``.

    The Payload Length is 0 and the Jumbo Payload option carries the size (RFC 2675 section 2),
    so a ``payload`` short of the 69,992 octets left is one the snaplen cut. The Hop-by-Hop
    header's Next Header is ``nxt``.
    """
    return (b'\x60\x00\x00\x00\x00\x00\x00\x40' + wire.IPV6_A + wire.IPV6_B
            + bytes([nxt]) + bytes.fromhex('00c20400011170') + payload)


def segmentation_offload(payload: bytes, proto: int = 17) -> bytes:
    """An IPv4 packet of Total Length 0, read as TSO's, carrying ``payload`` as protocol ``proto`` to the end."""
    header = bytearray(b'\x45\x00\x00\x00\x12\x34\x00\x00\x40' + bytes([proto]) + b'\x00\x00'
                       + wire.IPV4_A + wire.IPV4_B)
    header[10:12] = wire.checksum(bytes(header)).to_bytes(2, 'big')
    return bytes(header) + payload


def message(length: int) -> str:
    """The warning for a Length of ``length``."""
    return (f'UDP: Length {length} is below its header length 8, so the rest of the data is its payload, '
            'kept raw as no Length bounds it')


def warned(text: str) -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for the warning ``text``: logged, then warned."""
    return [f'logged: {text}', f'warned: {text}']


class TestLengthBelowHeader(unittest.TestCase):
    """Parse, rebuild and construction of a UDP Length below 8, under each ``PCAPKIT_MIMIC`` value."""

    def parse(self, data: bytes) -> 'Any':
        """``data`` parsed as UDP on its own."""
        from pcapkit.protocols.transport.udp.protocol import UDP

        return UDP(data)

    def build(self, length: int) -> 'Any':
        """A UDP datagram of Length ``length`` constructed from its fields."""
        from pcapkit.protocols.transport.udp.protocol import UDP

        return UDP.from_fields(srcport=40000, dstport=9, total_length=length, checksum=b'\x00\x00', payload=DATA)

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for length in BELOW:
            with self.subTest(length=length):
                with reported() as messages:
                    layer = self.parse(datagram(length))
                self.assertEqual(messages, warned(message(length)))
                # The rest of the datagram is the payload, kept raw.
                self.assertIsInstance(layer.payload, Raw)
                self.assertEqual((layer.info.len, layer.payload.data), (length, DATA))
                self.assertRebuilds(layer, warned(message(length)))

    def test_in_a_frame(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        frame = wire.ethernet(wire.ipv4(datagram(4)), 0x0800)
        with reported() as messages:
            layer = Ethernet(frame)
        udp = layer.payload.payload
        self.assertIsInstance(udp, UDP)
        self.assertIsInstance(udp.payload, Raw)
        self.assertEqual((messages, udp.payload.data), (warned(message(4)), DATA))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for length in BELOW:
            with self.subTest(length=length):
                with self.assertRaisesRegex(ProtocolError, rf'^UDP: Length {length} is below its header length 8'):
                    self.build(length)

    def test_eight_or_more_is_silent(self) -> None:
        for length in (8, 12, 8 + len(DATA)):
            with self.subTest(length=length):
                with reported() as messages:
                    layer = self.parse(datagram(length))
                self.assertEqual(messages, [])
                self.assertRebuilds(layer, [])
                with reported() as messages:
                    built = self.build(length)
                self.assertEqual((built.data.hex(), messages), (datagram(length).hex(), []))

    def test_a_jumbogram_and_a_cut_are_silent(self) -> None:
        # RFC 2675 section 4: a Length of 0 on a datagram over 65,535 octets.
        with reported() as messages:
            self.parse(datagram(0, bytes(0x10000)))
        self.assertEqual(messages, [])
        # 65,535 octets in all is no jumbogram's.
        with reported() as messages:
            self.parse(datagram(0, bytes(0xFFFF - 8)))
        self.assertEqual(messages, warned(message(0)))
        # Parsed on its own, a Length the data ends inside is the short read's zero.
        for data in (datagram(0x1234)[:4], datagram(0x1234)[:5]):
            with self.subTest(octets=len(data)):
                with reported() as messages:
                    self.parse(data)
                self.assertEqual([item for item in messages if 'below its header' in item], [])

    def test_a_cut_jumbogram_is_the_datagram_it_declares(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        # 68 octets captured of a jumbogram declaring 70,000 past its header (RFC 2675 section 4).
        packet = jumbogram(datagram(0, bytes(12)))
        with reported() as messages:
            layer = IPv6(io.BytesIO(packet), len(packet))
        udp = layer.payload
        self.assertIsInstance(udp, UDP)
        self.assertIsInstance(udp.payload, Raw)
        self.assertEqual((messages, udp.info.len, udp.payload.data), ([], 0, bytes(12)))
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = IPv6.from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages), (packet.hex(), layer.info, []))
        # On its own, the length the read is given is the one declared, and octets past it are no part of it.
        with reported() as messages:
            UDP(io.BytesIO(datagram(0)), 0x10000)
        self.assertEqual(messages, [])
        with reported() as messages:
            UDP(datagram(0, bytes(0x10000)), 8 + len(DATA))
        self.assertEqual(messages, warned(message(0)))

    def test_a_jumbogram_has_a_length_of_0(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        # Another Length below 8 on a datagram over 65,535 octets, captured or declared, is no jumbogram's.
        for length in BELOW[1:]:
            with self.subTest(length=length):
                with reported() as messages:
                    self.parse(datagram(length, bytes(0x10000)))
                self.assertEqual(messages, warned(message(length)))
                packet = jumbogram(datagram(length, bytes(12)))
                with reported() as messages:
                    IPv6(io.BytesIO(packet), len(packet))
                self.assertEqual(messages, warned(message(length)))

    def test_ipv4_carries_no_jumbogram(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.udp.protocol import UDP

        # A jumbogram is an IPv6 packet's (RFC 2675 section 4), so over IPv4 a Length of 0 warns at any size,
        # as tshark 5.0.1 flags it ``udp.length.bad``, behind AH or an IPv6 extension header too. HIP and MH
        # hand their UDP the packet info as the others do, though tshark dissects neither's payload.
        udp = datagram(0, bytes(0x10000))
        carriers = [('IPv4', segmentation_offload(udp)), ('AH', segmentation_offload(AH + udp, 51)),
                    ('HIP', segmentation_offload(HIP + udp, 139)),
                    ('AH + HOPOPT', segmentation_offload(bytes([0]) + AH[1:] + EXTENSIONS['HOPOPT'][1] + udp, 51))]
        carriers += [(name, segmentation_offload(header + udp, proto)) for name, (proto, header) in EXTENSIONS.items()]
        for carrier, packet in carriers:
            for value in (None, 'wireshark'):
                with self.subTest(carrier=carrier, mimic=value), mimic(value):
                    with reported() as messages:
                        layer = IPv4(io.BytesIO(packet), len(packet))
                    self.assertIsInstance(layer['UDP'], UDP)
                    self.assertEqual([item for item in messages if 'UDP:' in item], warned(message(0)))

    def test_a_generic_extension_header_hands_on_the_packet_info(self) -> None:
        from unittest import mock

        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESPContext, SecurityAssociation
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext

        # IPv4 carries no generic header, which needs IPv6, so this one is ESP-NULL's plaintext: an
        # experimental header (253, RFC 3692), which only a direct registration gives the generic parser,
        # then Destination Options whose MPL seed is the IPv6 source (RFC 7731 section 3).
        plaintext = (bytes([60, 0, 0, 0, 0, 0, 0, 0]) + bytes([17, 0, 0x6D, 2, 0, 5, 1, 0])
                     + datagram(8 + len(DATA)))
        esp = struct.pack('!II', 7, 3) + plaintext + bytes([1, 2, 2, 253])
        packet = struct.pack('!IHBB', 6 << 28, len(esp), 50, 64) + wire.IPV6_A + wire.IPV6_B + esp
        with mock.patch.dict(Internet.__proto__, {TransType(253): IPv6_Ext}):
            layer = IPv6(io.BytesIO(packet), len(packet), context=ESPContext(SecurityAssociation(spi=7)))
        options = layer.info.esp.ipv6_ext.ipv6_opts.options
        self.assertEqual([getattr(option, 'seed_id', None) for option in options.values()],
                         [ipaddress.ip_address(wire.IPV6_A), None])

    def test_an_ipv6_jumbogram_behind_ah_is_one(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.transport.udp.protocol import UDP

        # In IPv6, AH is an extension header, so the UDP after it is the jumbogram's, which tshark 5.0.1
        # sizes by the Jumbo Payload Length and does not flag.
        packet = jumbogram(AH + datagram(0, bytes(12)), 51)
        for value in (None, 'wireshark'):
            with self.subTest(mimic=value), mimic(value):
                with reported() as messages:
                    layer = IPv6(io.BytesIO(packet), len(packet))
                self.assertIsInstance(layer['UDP'], UDP)
                self.assertEqual(([item for item in messages if 'below its header' in item], layer['UDP'].info.len),
                                 ([], 0))

    def test_dpkt_and_scapy_read_and_build_silently(self) -> None:
        for value in ('dpkt', 'scapy'):
            for length in BELOW:
                with self.subTest(mimic=value, length=length), mimic(value):
                    with reported() as messages:
                        layer = self.parse(datagram(length))
                    self.assertEqual(messages, [])
                    self.assertRebuilds(layer, [])
                    with reported() as messages:
                        built = self.build(length)
                    self.assertEqual((built.data.hex(), messages), (datagram(length).hex(), []))

    def test_wireshark_is_as_unset(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('wireshark'):
            for length in BELOW:
                with self.subTest(length=length):
                    with reported() as messages:
                        layer = self.parse(datagram(length))
                    self.assertEqual(messages, warned(message(length)))
                    self.assertRebuilds(layer, warned(message(length)))
                    with self.assertRaisesRegex(ProtocolError, rf'^UDP: Length {length} is below'):
                        self.build(length)


if __name__ == '__main__':
    unittest.main()
