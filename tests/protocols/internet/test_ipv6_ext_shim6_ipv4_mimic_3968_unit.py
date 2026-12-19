# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, a Shim6 header over IPv4 reads on, as tshark reads it.

GitHub issue #3968. ``IPv6_Ext.__post_init__`` refuses a Shim6 header (RFC 5533) whose
enclosing IP layer is not IPv6, so an IPv4 payload of protocol number 140 is kept
``Raw``. Unset, and under ``dpkt`` and ``scapy``, that refusal stays; under
``wireshark`` the header reads as over IPv6, and so does its next layer, as
``dissect_shim6`` (``epan/dissectors/packet-shim6.c``) hands what follows the header to
``ipv6_dissect_next`` under either IP version. tshark 5.0.1 reads the frame below as
``ip:shim6:udp``. DPKT's ``IP.unpack`` keeps a payload of a protocol number it has no
class for as octets, and Scapy 2.8.0 binds no class to ``IP`` at 140, so ``Raw`` reads it.

"""
from __future__ import annotations

import io
import unittest

from tests._support import HAS_DPKT, HAS_SCAPY, VALUES, collect_warnings, mimic, skip_unless_pinned

#: Test tier (#1958): one frame under each value of one process variable,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Shim6 payload extension header (RFC 5533 section 5.1): Next Header UDP, Hdr Ext
#: Len 0, then the P bit set and a Receiver Context Tag of 0.
SHIM6 = bytes.fromhex('1100') + bytes.fromhex('800000000000')

#: UDP from 1234 to 9, Length 16, Checksum 0, carrying ``payload!``.
UDP = bytes.fromhex('04d20009' + '00100000') + b'payload!'

#: The issue's frame: IPv4 from 192.0.2.1 to 198.51.100.2, Protocol 140, then the two above.
FRAME = bytes.fromhex('4500002c12340000408c7bdb' + 'c0000201' + 'c6336402') + SHIM6 + UDP

#: What the refusal keeps as the error of the ``Raw`` payload.
REFUSED = 'IPv6_Ext: invalid version: must be 6, not 4'


def parse(octets: bytes = FRAME):  # type: ignore[no-untyped-def]
    """The IPv4 layer ``octets`` parse as."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4

    return IPv4(io.BytesIO(octets), len(octets))


def build():  # type: ignore[no-untyped-def]
    """The issue's frame, constructed from its fields."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
    from pcapkit.protocols.transport.udp.protocol import UDP as Proto_UDP

    udp = Proto_UDP.from_fields(srcport=1234, dstport=9, payload=b'payload!')
    shim6 = IPv6_Ext.from_fields(next=17, len=0, data=SHIM6[2:], payload=udp)
    return IPv4.from_fields(src='192.0.2.1', dst='198.51.100.2', ttl=64, id=0x1234,
                            protocol=140, payload=shim6)


class _Readings(unittest.TestCase):
    """What a frame reads as, read on or refused."""

    def assertReadOn(self, ipv4) -> None:  # type: ignore[no-untyped-def] # pylint: disable=invalid-name
        """The Shim6 header and its UDP read as tshark 5.0.1 reads them."""
        from pcapkit.const.ipv6.extension_header import ExtensionHeader
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
        from pcapkit.protocols.transport.udp.protocol import UDP as Proto_UDP

        shim6 = ipv4.payload
        self.assertIs(type(shim6), IPv6_Ext)
        self.assertEqual(str(ipv4.protochain), 'IPv4:IPv6-Ext:UDP:Raw')
        self.assertIs(shim6.protocol, ExtensionHeader.Shim6)
        self.assertIs(shim6.next, TransType.UDP)
        self.assertEqual((shim6.info.len, shim6.length, shim6.info.data), (0, 8, SHIM6[2:]))
        udp = shim6.payload
        self.assertIs(type(udp), Proto_UDP)
        self.assertEqual((int(udp.info.srcport), int(udp.info.dstport), udp.info.len), (1234, 9, 16))
        self.assertEqual(udp.info.packet, b'payload!')

    def assertRefused(self, ipv4) -> None:  # type: ignore[no-untyped-def] # pylint: disable=invalid-name
        """The Shim6 header is kept ``Raw``, and nothing behind it is read."""
        from pcapkit.protocols.misc.raw.protocol import Raw

        self.assertIs(type(ipv4.payload), Raw)
        self.assertEqual(str(ipv4.protochain), 'IPv4:Shim6')
        self.assertEqual(str(ipv4.payload.info.error), REFUSED)
        self.assertEqual(ipv4.payload.data, SHIM6 + UDP)


class ReadTests(_Readings):
    """A parse, and its rebuild, under each value."""

    def test_wireshark_reads_the_header_and_its_next_layer(self) -> None:
        with mimic('wireshark'), collect_warnings() as messages:
            ipv4 = parse()
        self.assertEqual(messages, [])
        self.assertReadOn(ipv4)

    def test_every_other_value_keeps_the_refusal(self) -> None:
        for value in VALUES:
            if value == 'wireshark':
                continue
            with self.subTest(value=value), mimic(value), collect_warnings() as messages:
                ipv4 = parse()
                self.assertRefused(ipv4)
            self.assertEqual(messages, [])

    def test_a_rebuild_is_byte_exact(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for value in VALUES:
            with self.subTest(value=value), mimic(value), collect_warnings() as messages:
                ipv4 = IPv4.from_data(parse().info)
                self.assertEqual(ipv4.data, FRAME)
                self.assertEqual(type(ipv4.payload), type(parse().payload))
            self.assertEqual(messages, [])

    def test_a_header_parsed_alone_with_version_4(self) -> None:
        """The gate itself: the fallback parser reads under ``version=4`` only under ``wireshark``."""
        from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
        from pcapkit.utilities.exceptions import ProtocolError

        octets = SHIM6 + UDP
        with mimic('wireshark'):
            # pylint: disable-next=protected-access
            shim6 = IPv6_Ext._from_parent(io.BytesIO(octets), len(octets), version=4, alias=140)
        self.assertEqual(str(shim6.protochain), 'IPv6-Ext:UDP:Raw')
        for value in (None, 'dpkt', 'scapy'):
            with self.subTest(value=value), mimic(value), self.assertRaisesRegex(ProtocolError, f'^{REFUSED}$'):
                IPv6_Ext._from_parent(io.BytesIO(octets), len(octets), version=4, alias=140)  # pylint: disable=protected-access


class BuildTests(_Readings):
    """A construction builds the frame under each value, and reads its payload as a parse does."""

    def test_wireshark_reads_the_header_and_its_next_layer(self) -> None:
        with mimic('wireshark'), collect_warnings() as messages:
            ipv4 = build()
        self.assertEqual(messages, [])
        self.assertEqual(ipv4.data, FRAME)
        self.assertReadOn(ipv4)

    def test_every_other_value_keeps_the_refusal(self) -> None:
        for value in VALUES:
            if value == 'wireshark':
                continue
            with self.subTest(value=value), mimic(value), collect_warnings() as messages:
                ipv4 = build()
                self.assertEqual(ipv4.data, FRAME)
                self.assertRefused(ipv4)
            self.assertEqual(messages, [])


class EngineTests(unittest.TestCase):
    """DPKT and Scapy, where installed, read the frame as their rows say."""

    @unittest.skipUnless(HAS_DPKT, 'dpkt is not installed')
    def test_dpkt_keeps_the_payload_as_octets(self) -> None:
        import dpkt  # pylint: disable=import-error

        self.assertEqual(dpkt.ip.IP(FRAME).data, SHIM6 + UDP)

    @unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
    def test_scapy_reads_the_payload_as_raw(self) -> None:
        import scapy  # pylint: disable=import-error
        from scapy.layers.inet import IP  # pylint: disable=import-error
        from scapy.packet import Raw  # pylint: disable=import-error

        skip_unless_pinned(self, 'scapy', scapy.__version__)
        payload = IP(FRAME).payload
        self.assertIs(type(payload), Raw)
        self.assertEqual(bytes(payload), SHIM6 + UDP)


if __name__ == '__main__':
    unittest.main()
