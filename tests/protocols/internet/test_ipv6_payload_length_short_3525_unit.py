# -*- coding: utf-8 -*-
"""``IPv6.from_fields`` refuses a Payload Length, or a Jumbo Payload Length, shorter than its payload
(GitHub issues #3525 and #3530).

Found in #3521's cross-review: ``IPv6.from_fields(payload_length=6, payload=<8 octets>)`` built 48
octets silently under every ``PCAPKIT_MIMIC`` value, though RFC 8200 section 3 has the Payload Length
count the whole payload, extension headers included, and a parse reads the octets past it as the
trailer (#1209). Ruled (A) on #3525: such a construction is refused under every value, naming
``trailer`` for those octets, which builds the same frame. A zero beside a Hop-by-Hop Options header
is a jumbogram's, left to RFC 2675 section 3's rules (#3270), and refused alike if its Jumbo Payload
Length, which RFC 2675 section 2 has count the payload the same way, is shorter (#3530). A parsed
frame either length declares short rebuilds byte-exactly, its trailer kept (#3521). Scapy 2.8.0 and
dpkt 1.9.8 build either as given; where installed, each is checked to build the frame ``trailer``
builds, Scapy on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import sys
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site.
__tier__ = 'LATEST'

#: Whether each engine is installed.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Every value.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The issue's Router Solicitation, a UDP datagram, and a Hop-by-Hop Options header of one PadN.
SOLICITATION = bytes.fromhex('8500abcd00000000')
UDP = wire.udp(b'')
HBH = bytes.fromhex('1100010400000000')

#: Frames whose Payload Length declares fewer octets than follow the header: Payload Length, Next
#: Header, the octets after the header.
SHORT = {
    'the issue': (6, 58, SOLICITATION),
    'UDP and two octets': (8, 17, UDP + b'\xaa\xbb'),
    'Hop-by-Hop Options, UDP and two octets': (16, 0, HBH + UDP + b'\xcc\xdd'),
    'Hop-by-Hop Options alone counted': (8, 0, HBH + UDP),
    'Payload Length 0 and UDP': (0, 17, UDP),
}


#: The Jumbo Payload Length of the jumbograms below.
JUMBO = 70000


def jumbogram(length: int, size: int) -> bytes:
    """A jumbogram's payload of ``size`` octets: a Hop-by-Hop Options header of one Jumbo Payload
    option of ``length``, then zeros."""
    return bytes.fromhex('3b00c204') + length.to_bytes(4, 'big') + bytes(size - 8)


def ipv6(plen: int, nxt: int, body: bytes) -> bytes:
    """An IPv6 packet, its Payload Length as given, then ``body``."""
    return b'\x60\x00\x00\x00' + plen.to_bytes(2, 'big') + bytes([nxt, 64]) + wire.IPV6_A + wire.IPV6_B + body


def message(plen: int, size: int) -> str:
    """What a construction of ``plen`` with a payload of ``size`` octets is refused with."""
    return f'IPv6: Payload Length {plen} is shorter than the {size}-octet payload; pass the octets past it as trailer'


def jumbo_message(length: int, size: int) -> str:
    """What a jumbogram of Jumbo Payload Length ``length`` and a ``size``-octet payload is refused with."""
    return (f'IPv6: Jumbo Payload Length {length} is shorter than the {size}-octet payload; '
            'pass the octets past it as trailer')


def framing_message(name: str, length: int, size: int) -> str:
    """What ``wireshark`` refuses a construction whose ``name`` of ``length`` runs past ``size`` octets with (#3531)."""
    return f'IPv6: {name} {length} exceeds the framing length of {size} octets'


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def make(**fields: 'Any') -> 'Any':
    """``IPv6.from_fields`` between the two addresses."""
    from pcapkit.protocols.internet.ipv6.protocol import IPv6

    return IPv6.from_fields(src=wire.IPV6_A, dst=wire.IPV6_B, **fields)


class RefusalTests(unittest.TestCase):
    """A construction whose ``payload_length`` is shorter than its payload is refused under every value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def assertRefused(self, plen: int, nxt: int, payload: 'Any', value: 'Optional[str]') -> None:  # pylint: disable=invalid-name
        """A construction of ``plen`` and ``payload`` is refused under ``value``, warning nothing."""
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic(value), reported() as messages:
            with self.assertRaises(ProtocolError) as caught:
                make(payload_length=plen, next=nxt, payload=payload)
        self.assertEqual(str(caught.exception), message(plen, len(payload)))
        self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_the_issues_construction(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value):
                self.assertRefused(6, 58, SOLICITATION, value)

    def test_every_shorter_length(self) -> None:
        # a zero included, as Next Header UDP makes it no jumbogram's
        payload = UDP + b'\xaa\xbb'
        for plen in range(len(payload)):
            for value in VALUES:
                with self.subTest(plen=plen, mimic=value):
                    self.assertRefused(plen, 17, payload, value)

    def test_one_leaving_the_extension_headers_out(self) -> None:
        # RFC 8200 section 3 counts them in the Payload Length, so the upper layer's alone is short
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT

        for label, payload in (('bytes', HBH + UDP), ('protocol', HOPOPT(HBH + UDP))):
            for plen in (1, len(UDP), len(HBH + UDP) - 1):
                for value in VALUES:
                    with self.subTest(payload=label, plen=plen, mimic=value):
                        self.assertRefused(plen, 0, payload, value)

    def test_a_parsed_layer_counts_its_own_trailer(self) -> None:
        # IPv6 in IPv6: the inner packet's UDP leaves two octets past its Payload Length
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        inner = ipv6(len(UDP), 17, UDP + b'\xaa\xbb')
        for value in VALUES:
            with self.subTest(mimic=value):
                self.assertRefused(len(inner) - 2, 41, IPv6(inner), value)
                with mimic(value), reported() as messages:
                    made = make(payload_length=len(inner), next=41, payload=IPv6(inner))
                self.assertEqual(messages, [])
                self.assertEqual(made.data.hex(), ipv6(len(inner), 41, inner).hex())
                self.assertEqual(str(made.protochain), 'IPv6:IPv6:UDP')

    def test_the_octets_past_it_build_as_trailer(self) -> None:
        # the frame the refused construction would have built, octet for octet
        for label, (plen, nxt, body) in SHORT.items():
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value), reported():
                    made = make(payload_length=plen, next=nxt, payload=body[:plen], trailer=body[plen:])
                    self.assertEqual(made.data.hex(), ipv6(plen, nxt, body).hex())
                    self.assertEqual(made.info.trailer.hex(), body[plen:].hex())


class BuiltTests(unittest.TestCase):
    """A ``payload_length`` no shorter than its payload, or a jumbogram's zero, builds as it did, but for one
    ``wireshark`` refuses as running past the payload (#3531)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_one_counting_the_extension_headers(self) -> None:
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT

        for label, payload in (('bytes', HBH + UDP), ('protocol', HOPOPT(HBH + UDP))):
            for value in VALUES:
                with self.subTest(payload=label, mimic=value):
                    with mimic(value), reported() as messages:
                        made = make(payload_length=len(HBH + UDP), next=0, payload=payload)
                    self.assertEqual(messages, [])
                    self.assertEqual(made.data.hex(), ipv6(len(HBH + UDP), 0, HBH + UDP).hex())
                    self.assertEqual(str(made.protochain), 'IPv6:HOPOPT:UDP')

    def test_an_equal_or_omitted_one_builds_and_a_longer_one_unless_under_wireshark(self) -> None:
        # a longer one reads back as a capture cut short of it, as a rebuild of one writes it (#1155),
        # but under wireshark it runs past the octets built, which tshark flags (#3531)
        from pcapkit.utilities.exceptions import ProtocolError

        for plen in (len(UDP), None, len(UDP) + 4):
            for value in VALUES:
                with self.subTest(plen=plen, mimic=value):
                    if value == 'wireshark' and plen == len(UDP) + 4:
                        with mimic(value), reported() as messages, self.assertRaises(ProtocolError) as caught:
                            make(payload_length=plen, next=17, payload=UDP)
                        self.assertEqual(str(caught.exception), framing_message('Payload Length', plen, len(UDP)))
                        self.assertEqual([item for item in messages if item.startswith('warned:')], [])
                        continue
                    with mimic(value), reported() as messages:
                        made = make(payload_length=plen, next=17, payload=UDP)
                    self.assertEqual(messages, [])
                    self.assertEqual(made.data.hex(), ipv6(len(UDP) if plen is None else plen, 17, UDP).hex())

    def test_a_zero_beside_a_hop_by_hop_header_is_rfc_2675s(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        # its Jumbo Payload Length runs past the octets built, which wireshark refuses (#3531)
        jumbo = bytes([6, 0, 0xC2, 4]) + (70000).to_bytes(4, 'big') + wire.tcp(b'', seq=1)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), reported():
                if value == 'wireshark':
                    with self.assertRaises(ProtocolError) as caught:
                        make(payload_length=0, next=0, payload=jumbo)
                    self.assertEqual(str(caught.exception),
                                     framing_message('Jumbo Payload Length', 70000, len(jumbo)))
                    continue
                made = make(payload_length=0, next=0, payload=jumbo)
                self.assertEqual(made.data.hex(), ipv6(0, 0, jumbo).hex())

        # with no Jumbo Payload option, refused as RFC 2675 section 3 has it, where dpkt and scapy build it
        for value in VALUES:
            with self.subTest(mimic=value, jumbo=False), mimic(value), reported():
                if value in ('dpkt', 'scapy'):
                    self.assertEqual(make(payload_length=0, next=0, payload=HBH + UDP).data.hex(),
                                     ipv6(0, 0, HBH + UDP).hex())
                    continue
                with self.assertRaises(ProtocolError) as caught:
                    make(payload_length=0, next=0, payload=HBH + UDP)
                self.assertEqual(str(caught.exception),
                                 'IPv6: Payload Length 0 and a Hop-by-Hop Options header with no Jumbo Payload option')


class RebuildTests(unittest.TestCase):
    """A frame its Payload Length declares short reads the rest as its trailer and rebuilds byte-exactly."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_each_frame_under_every_value(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for label, (plen, nxt, body) in SHORT.items():
            frame = ipv6(plen, nxt, body)
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    with reported() as parsed:
                        packet = IPv6(frame)
                    self.assertEqual(packet.info.trailer.hex(), body[plen:].hex())
                    for data in (packet.info, packet.info.to_dict()):
                        with reported() as rebuilt:
                            again = IPv6.from_data(data)
                        self.assertEqual(again.data.hex(), frame.hex())
                        self.assertEqual(rebuilt, parsed)
                    eth = wire.ethernet(frame, 0x86DD)
                    with reported():
                        self.assertEqual(Ethernet.from_data(Ethernet(eth).info).data.hex(), eth.hex())


class JumbogramTests(unittest.TestCase):
    """A jumbogram whose Jumbo Payload Length is shorter than its payload is refused alike (#3530)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_shorter_one_is_refused(self) -> None:
        # given or computed, the zero Payload Length leaves the length to the option
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.utilities.exceptions import ProtocolError

        for length, size in ((JUMBO, JUMBO + 10), (JUMBO, JUMBO + 1), (65536, 65544)):
            octets = jumbogram(length, size)
            for label, payload in (('bytes', octets), ('protocol', HOPOPT(octets))):
                for plen in (0, None):
                    for value in VALUES:
                        with self.subTest(length=length, size=size, payload=label, plen=plen, mimic=value):
                            with mimic(value), reported() as messages:
                                with self.assertRaises(ProtocolError) as caught:
                                    make(payload_length=plen, next=0, payload=payload)
                            self.assertEqual(str(caught.exception), jumbo_message(length, size))
                            self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_an_equal_one_builds_and_a_longer_one_unless_under_wireshark(self) -> None:
        # a longer one reads back as a capture cut short of it, as with the Payload Length, and wireshark
        # refuses it alike (#3531)
        from pcapkit.utilities.exceptions import ProtocolError

        for size in (JUMBO, JUMBO - 10):
            payload = jumbogram(JUMBO, size)
            for plen in (0, None):
                for value in VALUES:
                    with self.subTest(size=size, plen=plen, mimic=value):
                        if value == 'wireshark' and size < JUMBO:
                            with mimic(value), reported() as messages, self.assertRaises(ProtocolError) as caught:
                                make(payload_length=plen, next=0, payload=payload)
                            self.assertEqual(str(caught.exception),
                                             framing_message('Jumbo Payload Length', JUMBO, size))
                            self.assertEqual([item for item in messages if item.startswith('warned:')], [])
                            continue
                        with mimic(value), reported() as messages:
                            made = make(payload_length=plen, next=0, payload=payload)
                        self.assertEqual(messages, [])
                        self.assertEqual(made.data, ipv6(0, 0, payload))

    def test_its_rfc_2675_errors_stay_reads(self) -> None:
        # one below 65,536, shorter or not, is refused as RFC 2675 section 3 has it, where dpkt and scapy build it
        from pcapkit.utilities.exceptions import ProtocolError

        for length, size in ((100, 100), (100, 200), (0, 8)):
            payload = jumbogram(length, size)
            for value in VALUES:
                with self.subTest(length=length, size=size, mimic=value), mimic(value), reported():
                    if value in ('dpkt', 'scapy'):
                        self.assertEqual(make(payload_length=0, next=0, payload=payload).data, ipv6(0, 0, payload))
                        continue
                    with self.assertRaises(ProtocolError) as caught:
                        make(payload_length=0, next=0, payload=payload)
                    self.assertEqual(str(caught.exception),
                                     f'IPv6: Jumbo Payload Length {length}, not greater than 65,535')

    def test_the_octets_past_it_build_as_trailer(self) -> None:
        payload = jumbogram(JUMBO, JUMBO + 10)
        for value in VALUES:
            with self.subTest(mimic=value):
                with mimic(value), reported() as messages:
                    made = make(payload_length=0, next=0, payload=payload[:JUMBO], trailer=payload[JUMBO:])
                self.assertEqual(messages, [])
                self.assertEqual(made.data, ipv6(0, 0, payload))
                self.assertEqual(made.info.trailer, bytes(10))

    def test_a_parsed_one_rebuilds_byte_exactly(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        frame = ipv6(0, 0, jumbogram(JUMBO, JUMBO + 10))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with reported() as parsed:
                    packet = IPv6(frame)
                self.assertEqual(packet.info.trailer, bytes(10))
                for data in (packet.info, packet.info.to_dict()):
                    with reported() as rebuilt:
                        again = IPv6.from_data(data)
                    self.assertEqual(again.data, frame)
                    self.assertEqual(rebuilt, parsed)
                eth = wire.ethernet(frame, 0x86DD)
                with reported():
                    self.assertEqual(Ethernet.from_data(Ethernet(eth).info).data, eth)


class TheInstalledEnginesTests(unittest.TestCase):
    """Scapy and dpkt build each ``plen`` as given, the frame its ``trailer`` construction builds."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def ours(self, plen: int, nxt: int, body: bytes, end: 'Optional[int]' = None) -> bytes:
        """The frame :mod:`pcapkit` builds with the octets past ``end``, else ``plen``, as its trailer."""
        end = plen if end is None else end
        with reported():
            return make(payload_length=plen, next=nxt, payload=body[:end], trailer=body[end:]).data

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy(self) -> None:
        from scapy import VERSION
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Padding, Raw

        skip_unless_pinned(self, 'scapy', VERSION)
        for label, (plen, nxt, body) in SHORT.items():
            with self.subTest(case=label):
                theirs = bytes(Scapy_IPv6(plen=plen, nh=nxt, hlim=64, src='2001:db8::1', dst='2001:db8::2')
                               / Raw(body))
                self.assertEqual(theirs.hex(), self.ours(plen, nxt, body).hex())
                # and read the octets past it back as padding, which pcapkit reads as its trailer
                self.assertEqual(bytes(Scapy_IPv6(theirs)[Padding]).hex(), body[plen:].hex())
        with self.subTest(case='a jumbogram'):
            body = jumbogram(JUMBO, JUMBO + 10)
            theirs = bytes(Scapy_IPv6(plen=0, nh=0, hlim=64, src='2001:db8::1', dst='2001:db8::2') / Raw(body))
            self.assertEqual(theirs, self.ours(0, 0, body, JUMBO))
            # reading the Jumbo Payload Length in host byte order, it keeps them as payload on a little-endian host
            if sys.byteorder == 'little':
                self.assertFalse(Scapy_IPv6(theirs).haslayer(Padding))

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt(self) -> None:
        from dpkt.ip6 import IP6

        for label, (plen, nxt, body) in SHORT.items():
            with self.subTest(case=label):
                theirs = bytes(IP6(v_fc_flow=0x60000000, plen=plen, nxt=nxt, hlim=64,
                                   src=wire.IPV6_A, dst=wire.IPV6_B, data=body))
                self.assertEqual(theirs.hex(), self.ours(plen, nxt, body).hex())
        # and drop the octets past it, reading the payload to the Payload Length
        self.assertEqual(bytes(IP6(ipv6(6, 58, SOLICITATION)).data).hex(), SOLICITATION[:6].hex())
        body = jumbogram(JUMBO, JUMBO + 10)
        theirs = bytes(IP6(v_fc_flow=0x60000000, plen=0, nxt=0, hlim=64, src=wire.IPV6_A, dst=wire.IPV6_B, data=body))
        self.assertEqual(theirs, self.ours(0, 0, body, JUMBO))
        # and read all of a jumbogram's past the Hop-by-Hop Options header, the Jumbo Payload option unread
        self.assertEqual(len(IP6(theirs).data), len(body) - 8)


if __name__ == '__main__':
    unittest.main()
