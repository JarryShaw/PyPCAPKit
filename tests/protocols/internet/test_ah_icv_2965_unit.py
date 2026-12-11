# -*- coding: utf-8 -*-
"""GitHub issue #2965: AH's ICV, verified over the IP header's immutable fields.

======================= ===================================================================
Class                   Pins
======================= ===================================================================
``IPv4Tests``           RFC 4302 s3.3.3.1.1 and Appendix A1: the zeroed fields, each option
                        by type, and a source route's final destination
``IPv6Tests``           RFC 4302 s3.3.3.1.2 and Appendix A2: the zeroed fields, option data
                        that may change, Routing types 0 and 2, a whole packet's Fragment
                        header, the ICV padding, and RFC 6275 s9.3.1's Home Address
``RefusalTests``        what cannot be verified, and says so as ``NO_IP_HEADER``, quietly
``StatusTests``         ``NO_SA``, ``AUTH_FAILED`` and ``TRUNCATED``, and no context
``SequenceTests``       RFC 4302 s3.3.3.2.2's high-order bits, inferred by Appendix B2.2
``KnownAnswerTests``    packets Scapy 2.8.0's ``SecurityAssociation.encrypt`` sealed, and an
                        AES-CMAC-96 ICV computed by cryptography
``AssociationTests``    ``AHAssociation`` and ``AHContext``
``IPsecModuleTests``    what ``pcapkit.corekit.ipsec`` gives ESP and AH alike
======================= ===================================================================

Each packet is built here, and its ICV computed with :mod:`hmac` over the receiver's
view the test writes out by hand from the RFC, independently of pcapkit.

"""
from __future__ import annotations

import hmac
import importlib.util
import ipaddress
import struct
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the round trips and known answers run on every interpreter, as
#: #2963's do, and cryptography's releases vary by interpreter.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


def _cryptography_imports() -> bool:
    """Whether cryptography is installed and its compiled binding loads (#3201)."""
    if importlib.util.find_spec('cryptography') is None:
        return False
    try:
        import cryptography.hazmat.primitives.cmac  # pylint: disable=import-outside-toplevel,unused-import
    except ImportError:
        return False
    return True


HAS_CRYPTO = _cryptography_imports()

SPI = 0x2965
#: HMAC-SHA2-256-128's key, and HMAC-SHA1-96's.
KEY = bytes(range(32))
SHA1_KEY = bytes(range(20))
#: What follows the Authentication Header, under Next Header 59.
BODY = b'pcapkit-2965'
NO_NEXT = 59
IDENT = 0x2965


def v4(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def v6(text: str) -> bytes:
    return ipaddress.IPv6Address(text).packed


SRC4, DST4, HOP4 = v4('192.0.2.1'), v4('198.51.100.2'), v4('203.0.113.9')
SRC6, DST6 = v6('2001:db8::1'), v6('2001:db8::2')
HOME, CARE_OF = v6('2001:db8::a'), v6('2001:db8::c')
H1, H2, H3 = v6('2001:db8::11'), v6('2001:db8::12'), v6('2001:db8::13')

#: Algorithm keywords of an SA, and of :func:`seal`.
SHA256 = {'integrity': 'HMAC_SHA2_256_128', 'integrity_key': KEY}
SHA1 = {'integrity': 'HMAC_SHA1_96', 'integrity_key': SHA1_KEY}
SEAL_SHA1 = {'key': SHA1_KEY, 'digest': 'sha1', 'length': 12}

#: Scapy 2.8.0, ``SecurityAssociation(AH, spi=0x1234, seq_num=7,
#: auth_algo='SHA2-256-128', auth_key=bytes(range(32))).encrypt(...)`` of
#: ``IP(src='192.0.2.1', dst='198.51.100.2', tos=0xB8, ttl=17, id=0x4242,
#: flags='DF') / UDP(sport=4000, dport=5000) / b'scapy'``.
SCAPY_V4 = bytes.fromhex(
    '45b8003d4242400011333a5dc0000201c6336402'
    '1105000000001234000000075d913920ec866f31379fd1a104d42200'
    '0fa01388000da2a07363617079')
#: Scapy 2.8.0, ``SecurityAssociation(AH, spi=0x99, seq_num=3,
#: auth_algo='HMAC-SHA1-96', auth_key=bytes(range(20))).encrypt(...)`` of
#: ``IPv6(src='2001:db8::1', dst='2001:db8::2', tc=0x2E, fl=0x12345, hlim=9) /
#: IPv6ExtHdrHopByHop(options=[PadN(otype=0x3E, optdata=b'ab')]) /
#: UDP(sport=4000, dport=5000) / b'scapy'``, whose option data may change.
SCAPY_V6 = bytes.fromhex(
    '62e12345002d0009'
    '20010db8000000000000000000000001'
    '20010db8000000000000000000000002'
    '33003e0261620100'
    '110400000000009900000003579bb27076d898d89b889863'
    '0fa01388000d33637363617079')


def checksum(data: bytes) -> int:
    """The Internet checksum of ``data``."""
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(body: bytes, *, tos: int = 0, frag: int = 0, ttl: int = 64, options: bytes = b'',
         total: 'int | None' = None, dst: bytes = DST4, ident: int = IDENT,
         check: bool = True) -> bytes:
    """An IPv4 datagram carrying ``body`` as protocol 51."""
    size = 20 + len(options)
    total = size + len(body) if total is None else total
    header = struct.pack('!BBHHHBBH4s4s', 0x40 | size // 4, tos, total, ident, frag, ttl, 51, 0,
                         SRC4, dst) + options
    if check:
        header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    return header + body


def view4(total: int, **kwargs: 'Any') -> bytes:
    """An IPv4 header as RFC 4302 s3.3.3.1.1 has the receiver see it: TOS, flags,
    fragment offset, TTL and checksum zero."""
    return ipv4(b'', tos=0, frag=0, ttl=0, total=total, check=False, **kwargs)


def ipv6(body: bytes, *, nxt: int, tc: int = 0, flow: int = 0, hlim: int = 64,
         plen: 'int | None' = None, src: bytes = SRC6, dst: bytes = DST6) -> bytes:
    """An IPv6 packet carrying ``body``, its first Next Header ``nxt``."""
    plen = len(body) if plen is None else plen
    return struct.pack('!IHBB', (6 << 28) | (tc << 20) | flow, plen, nxt, hlim) + src + dst + body


def view6(plen: int, *, nxt: int, **kwargs: 'Any') -> bytes:
    """An IPv6 header as RFC 4302 s3.3.3.1.2 has the receiver see it: Traffic
    Class, Flow Label and Hop Limit zero."""
    return ipv6(b'', nxt=nxt, plen=plen, hlim=0, **kwargs)


def ah(icv: bytes, *, nxt: int = NO_NEXT, spi: int = SPI, seq: int = 7) -> bytes:
    """An Authentication Header whose ICV field is ``icv``."""
    return struct.pack('!BBHII', nxt, (12 + len(icv)) // 4 - 2, 0, spi, seq) + icv


def seal(view: bytes, tail: bytes, *, key: bytes = KEY, digest: str = 'sha256', length: int = 16,
         pad: bytes = b'', high: bytes = b'', **kwargs: 'Any') -> bytes:
    """The Authentication Header whose ICV covers ``view``, the header itself
    with the ICV zeroed and ``pad`` kept, ``tail``, then ``high`` (RFC 4302 s3.3.3)."""
    zeroed = ah(bytes(length) + pad, **kwargs)
    icv = hmac.new(key, view + zeroed + tail + high, digest).digest()[:length]
    return ah(icv + pad, **kwargs)


def association(spi: 'int | None' = SPI, **kwargs: 'Any') -> 'Any':
    from pcapkit.protocols.internet.ah.protocol import AHAssociation

    for name, value in SHA256.items():
        kwargs.setdefault(name, value)
    return AHAssociation(spi, **kwargs)


def parse(klass: 'Any', packet: bytes, *associations: 'Any',
          context: bool = True) -> 'tuple[Any, list[Any], list[str]]':
    """Parse ``packet`` under the SAs, giving the layer, its AH data models, and
    the messages AH warned with."""
    from pcapkit.protocols.internet.ah.protocol import AHContext

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        ip = klass(packet, context=AHContext(*associations)) if context else klass(packet)
    if klass.__name__ == 'IPv4':
        infos = [ip.payload.info]
    else:
        infos = [header.info for header in ip.extension_headers.getlist(51)]
    return ip, infos, [str(item.message) for item in caught if str(item.message).startswith('AH: ')]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv4Tests(unittest.TestCase):
    """RFC 4302 s3.3.3.1.1 and Appendix A1."""

    def parse(self, packet: bytes, *associations: 'Any') -> 'tuple[Any, Any, list[str]]':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        ip, infos, warned = parse(IPv4, packet, *associations)
        return ip, infos[0], warned

    def test_the_mutable_fields_are_zeroed(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        total = 20 + 28 + len(BODY)
        sealed = seal(view4(total), BODY) + BODY
        for tos, frag, ttl in ((0xB8, 0x4000, 17), (0x02, 0, 1)):
            with self.subTest(tos=tos, frag=frag, ttl=ttl):
                sa = association()
                ip, info, warned = self.parse(ipv4(sealed, tos=tos, frag=frag, ttl=ttl), sa)
                self.assertEqual((info.status, info.error, info.esn, warned),
                                 (AHStatus.VERIFIED, None, None, []))
                self.assertEqual(sa.seq, 7)
                # the IPv4 data model shares AH's
                self.assertIs(ip.info.ah.status, AHStatus.VERIFIED)

        # the Identification is immutable
        sa = association()
        _, info, warned = self.parse(ipv4(sealed, ident=IDENT + 1), sa)
        error = 'AH: integrity check value does not verify for SPI 0x00002965 sequence 7'
        self.assertEqual((info.status, info.error, warned), (AHStatus.AUTH_FAILED, error, [error]))
        self.assertEqual(sa.seq, 0)

    def test_options_by_type(self) -> None:
        """Router Alert and No Operation are kept, Record Route is zeroed whole, and
        so are none of the octets after End of Option List."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        alert, tail = b'\x94\x04\x00\x00', b'\x00\xaa\xbb\xcc'
        wire = b'\x01' + alert + b'\x07\x07\x08' + v4('10.0.0.1') + tail
        seen = b'\x01' + alert + bytes(7) + tail
        total = 20 + len(wire) + 28 + len(BODY)
        packet = ipv4(seal(view4(total, options=seen), BODY) + BODY, options=wire, ttl=3)
        _, info, warned = self.parse(packet, association())
        self.assertEqual((info.status, warned), (AHStatus.VERIFIED, []))

    def test_a_source_route_names_the_final_destination(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        hop = v4('198.51.100.7')
        cases = (
            # loose, on its way to its first hop: the receiver sees the route's last address
            (b'\x83\x0b\x04' + hop + DST4 + b'\x00', HOP4),
            # strict, arrived, with no address left: the destination is the receiver's
            (b'\x89\x0b\x0c' + HOP4 + hop + b'\x00', DST4),
        )
        for wire, dst in cases:
            with self.subTest(option=wire[0]):
                total = 20 + len(wire) + 28 + len(BODY)
                view = view4(total, options=bytes(len(wire)), dst=DST4)
                packet = ipv4(seal(view, BODY) + BODY, options=wire, dst=dst)
                _, info, _ = self.parse(packet, association(destination='198.51.100.2'))
                self.assertIs(info.status, AHStatus.VERIFIED)
                _, info, _ = self.parse(packet, association(destination='203.0.113.9'))
                self.assertIs(info.status, AHStatus.NO_SA)

    def test_round_trip(self) -> None:
        """The outcome is no field of the header, and leaves every round trip as it was."""
        from pcapkit.protocols.internet.ah.protocol import AH, AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        total = 20 + 28 + len(BODY)
        packet = ipv4(seal(view4(total), BODY) + BODY, ttl=9)
        ip, info, _ = self.parse(packet, association())
        self.assertIs(info.status, AHStatus.VERIFIED)
        self.assertEqual(AH.from_data(info).data.hex(), packet[20:].hex())
        self.assertEqual(IPv4.from_data(ip.info).data.hex(), packet.hex())


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPv6Tests(unittest.TestCase):
    """RFC 4302 s3.3.3.1.2 and Appendix A2, and RFC 6275."""

    def parse(self, packet: bytes, *associations: 'Any') -> 'tuple[Any, Any, list[str]]':
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        ip, infos, warned = parse(IPv6, packet, *(associations or (association(**SHA1),)))
        return ip, infos[0], warned

    def check(self, view: bytes, wire: 'Any', **kwargs: 'Any') -> 'Any':
        """Seal over ``view`` with HMAC-SHA1-96, put the header and BODY after
        ``wire(...)``'s headers, and check it verifies."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        packet = wire(seal(view, BODY, **SEAL_SHA1) + BODY)
        ip, info, warned = self.parse(packet, *kwargs.pop('associations', ()))
        self.assertEqual((info.status, info.error, warned), (AHStatus.VERIFIED, None, []))
        return ip

    def test_the_mutable_fields_are_zeroed(self) -> None:
        plen = 24 + len(BODY)
        self.check(view6(plen, nxt=51),
                   lambda rest: ipv6(rest, nxt=51, tc=0x2E, flow=0x12345, hlim=9))

    def test_option_data_that_may_change_is_zeroed(self) -> None:
        """Option type 0x3E has its third-highest bit set, and 0x1E, Pad1 and PadN do not."""
        def hop(data: bytes) -> bytes:
            return bytes([51, 1, 0x3E, 2]) + data + bytes([0x1E, 2]) + b'cd' + bytes([0, 1, 3, 0, 0, 0])

        plen = 16 + 24 + len(BODY)
        self.check(view6(plen, nxt=0) + hop(bytes(2)), lambda rest: ipv6(hop(b'ab') + rest, nxt=0))

    def test_a_jumbo_payload_gives_the_extent(self) -> None:
        """Payload Length is zero; the Jumbo Payload option's type 0xC2 is immutable."""
        def hop(rest: bytes) -> bytes:
            return bytes([51, 0, 0xC2, 4]) + struct.pack('!I', 8 + len(rest))

        rest = bytes(24) + BODY
        self.check(view6(0, nxt=0) + hop(rest), lambda rest: ipv6(hop(rest) + rest, nxt=0, plen=0))

    def test_a_home_address_option_swaps_with_the_source(self) -> None:
        """RFC 6275 s9.3.1: the option holds the care-of address, the source the home address."""
        def options(address: bytes) -> bytes:
            return bytes([51, 2, 1, 2, 0, 0, 0xC9, 16]) + address

        plen = 24 + 24 + len(BODY)
        self.check(view6(plen, nxt=60, src=HOME) + options(CARE_OF),
                   lambda rest: ipv6(options(HOME) + rest, nxt=60, src=CARE_OF))

    def test_a_type_2_routing_header_reads_as_delivered(self) -> None:
        """RFC 6275 s6.4: the home address is the destination, the care-of address in the header."""
        def route(left: int, address: bytes) -> bytes:
            return bytes([51, 2, 2, left, 0, 0, 0, 0]) + address

        plen = 24 + 24 + len(BODY)
        self.check(view6(plen, nxt=43, dst=HOME) + route(0, CARE_OF),
                   lambda rest: ipv6(route(1, HOME) + rest, nxt=43, dst=CARE_OF),
                   associations=(association(destination='2001:db8::a', **SHA1),))

    def test_a_type_0_routing_header_reads_as_delivered(self) -> None:
        """Sent to H1 by way of H2 and H3, and now at H2: the receiver sees the
        addresses visited, and Segments Left zero (RFC 4302 Appendix A2)."""
        def route(left: int, *addresses: bytes) -> bytes:
            return bytes([51, 6, 0, left, 0, 0, 0, 0]) + b''.join(addresses)

        plen = 56 + 24 + len(BODY)
        self.check(view6(plen, nxt=43, dst=DST6) + route(0, H1, H2, H3),
                   lambda rest: ipv6(route(2, H1, H3, DST6) + rest, nxt=43, dst=H2))
        # one whose route is done reads as it is
        self.check(view6(plen, nxt=43) + route(0, H1, H2, H3),
                   lambda rest: ipv6(route(0, H1, H2, H3) + rest, nxt=43))

    def test_a_whole_packets_fragment_header_is_removed(self) -> None:
        """The Next Header naming it names what follows it, and Payload Length shrinks."""
        frag = bytes([51, 0, 0, 0, 0, 0, 0x29, 0x65])
        plen = 24 + len(BODY)
        self.check(view6(plen, nxt=51), lambda rest: ipv6(frag + rest, nxt=44))

        def hop(nxt: int) -> bytes:
            return bytes([nxt, 0, 1, 4, 0, 0, 0, 0])

        self.check(view6(8 + plen, nxt=0) + hop(51), lambda rest: ipv6(hop(44) + frag + rest, nxt=0))

    def test_the_padding_is_kept(self) -> None:
        """A 16-octet ICV is padded to 64 bits, and the padding counts as sent (RFC 4302 s3.3.3.2.1)."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        pad = b'\xde\xad\xbe\xef'
        view = view6(32 + len(BODY), nxt=51)
        packet = ipv6(seal(view, BODY, pad=pad) + BODY, nxt=51)
        _, info, _ = self.parse(packet, association())
        self.assertEqual((info.status, info.icv[16:]), (AHStatus.VERIFIED, pad))

        # an ICV computed with the padding zeroed too does not verify
        icv = hmac.new(KEY, view + ah(bytes(20)) + BODY, 'sha256').digest()[:16]
        _, info, _ = self.parse(ipv6(ah(icv + pad) + BODY, nxt=51), association())
        self.assertIs(info.status, AHStatus.AUTH_FAILED)

    def test_round_trip(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        hop = bytes([51, 0, 0x3E, 2]) + b'ab' + bytes([1, 0])
        ip = self.check(view6(8 + 24 + len(BODY), nxt=0) + hop[:4] + bytes(2) + hop[6:],
                        lambda rest: ipv6(hop + rest, nxt=0, hlim=1))
        packet = ip.data
        self.assertEqual(IPv6.from_data(ip.info).data.hex(), packet.hex())

    def test_the_option_walk_refuses_a_malformed_option(self) -> None:
        """Options the Hop-by-Hop parser read would not get here; the walk still bounds itself."""
        from pcapkit.utilities.exceptions import ProtocolError

        ip = self.check(view6(24 + len(BODY), nxt=51), lambda rest: ipv6(rest, nxt=51))
        for octets, kind in ((bytes([59, 0, 0x3E, 9, 0, 0, 0, 0]), '0x3e'),
                             (bytes([59, 0, 0, 0, 0, 0, 0, 1]), '0x01')):
            with self.subTest(kind=kind), self.assertRaises(ProtocolError) as ctx:
                ip._ah_options(bytearray(octets))  # pylint: disable=protected-access
            self.assertEqual(str(ctx.exception), f'IPv6: [Opt {kind}] invalid length')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RefusalTests(unittest.TestCase):
    """What the ICV cannot be computed over is ``NO_IP_HEADER``, without a warning."""

    def check(self, klass: 'Any', packet: bytes, error: str, *, index: int = 0) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        _, infos, warned = parse(klass, packet, association(**SHA1))
        self.assertEqual((infos[index].status, infos[index].error, warned),
                         (AHStatus.NO_IP_HEADER, error, []))

    def test_ipv4(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        rest = ah(bytes(12)) + BODY
        self.check(IPv4, ipv4(rest, frag=0x2000),
                   'IPv4: fragment; the ICV covers the reassembled datagram (RFC 4302 s3.4.1)')
        with warnings.catch_warnings():
            # the header's own short read, which is not AH's to report
            warnings.simplefilter('ignore')
            self.check(IPv4, ipv4(rest, total=40),
                       'IPv4: Total Length 40 ends inside the Authentication Header')

    def test_ipv6(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        rest = ah(bytes(12)) + BODY
        undefined = 'ahead of the Authentication Header has mutable fields RFC 4302 Appendix A2 does not define'
        cases = (
            (ipv6(bytes([51, 0, 0, 1, 0, 0, 0, 1]) + rest, nxt=44),
             'IPv6: fragment; the ICV covers the reassembled packet (RFC 4302 s3.4.1)'),
            # a Segment Routing Header, for which RFC 8754 s7.5 leaves AH undefined, and RPL's
            (ipv6(bytes([51, 2, 4, 1, 0, 0, 0, 0]) + H1 + rest, nxt=43), f'IPv6: Routing type 4 {undefined}'),
            (ipv6(bytes([51, 2, 3, 1, 0, 0, 0, 0]) + H1 + rest, nxt=43), f'IPv6: Routing type 3 {undefined}'),
            (ipv6(bytes([51, 1]) + bytes(14) + rest, nxt=135), f'IPv6: Mobility_Header {undefined}'),
            (ipv6(bytes([51, 0, 0x80, 0, 0, 0, 0, 1]) + rest, nxt=140), f'IPv6: Shim6 {undefined}'),
            (ipv6(bytes([43, 2, 2, 1, 0, 0, 0, 0]) + H1 + bytes([51, 2, 2, 1, 0, 0, 0, 0]) + H2 + rest,
                  nxt=43), 'IPv6: Routing headers with segments left'),
            (ipv6(bytes([51, 2, 2, 2, 0, 0, 0, 0]) + H1 + rest, nxt=43), 'IPv6: Routing type 2 malformed'),
        )
        with warnings.catch_warnings():
            # what the headers ahead warn of themselves, which is not AH's to report
            warnings.simplefilter('ignore')
            for packet, error in cases:
                with self.subTest(error=error):
                    self.check(IPv6, packet, error)
            self.check(IPv6, ipv6(rest, nxt=51, plen=20),
                       'IPv6: Payload Length 20 ends inside the Authentication Header')

    def test_a_nested_header(self) -> None:
        """The inner header's ICV was computed before the outer one went in ahead of it."""
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        inner = ah(bytes(12))
        outer = seal(view6(48 + len(BODY), nxt=51), inner + BODY, nxt=51, **SEAL_SHA1)
        _, infos, _ = parse(IPv6, ipv6(outer + inner + BODY, nxt=51), association(**SHA1))
        self.assertIs(infos[0].status, AHStatus.VERIFIED)
        self.check(IPv6, ipv6(outer + inner + BODY, nxt=51), 'IPv6: another Authentication Header '
                   'ahead of this one, which its ICV was computed without', index=1)

    def test_a_header_on_its_own(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AH, AHContext, AHStatus

        packet = ah(bytes(16)) + BODY
        for spi, status, error in ((SPI, AHStatus.NO_IP_HEADER,
                                    'AH: no enclosing IP layer, whose header the ICV covers'),
                                   (SPI + 1, AHStatus.NO_SA, 'AH: no security association for SPI '
                                                             '0x00002965')):
            with self.subTest(spi=spi):
                info = AH(packet, context=AHContext(association(spi))).info
                self.assertEqual((info.status, info.error, info.esn), (status, error, None))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class StatusTests(unittest.TestCase):
    """The other outcomes, over IPv4."""

    def parse(self, packet: bytes, *associations: 'Any', context: bool = True) -> 'tuple[Any, list[str]]':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        _, infos, warned = parse(IPv4, packet, *associations, context=context)
        return infos[0], warned

    def sealed(self, **kwargs: 'Any') -> bytes:
        length = kwargs.get('length', 16)
        total = 20 + 12 + length + len(BODY)
        return ipv4(seal(view4(total), BODY, **kwargs) + BODY)

    def test_without_a_context_nothing_is_verified(self) -> None:
        info, warned = self.parse(self.sealed(), context=False)
        self.assertNotIn('status', info)
        self.assertEqual(warned, [])

    def test_no_security_association(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        for associations in ((), (association(SPI + 1),), (association(destination='192.0.2.1'),)):
            with self.subTest(associations=associations):
                info, warned = self.parse(self.sealed(), *associations)
                self.assertEqual((info.status, info.error, warned),
                                 (AHStatus.NO_SA, 'AH: no security association for SPI 0x00002965', []))

    def test_a_wrong_key_fails(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        info, warned = self.parse(self.sealed(), association(integrity_key=bytes(32)))
        error = 'AH: integrity check value does not verify for SPI 0x00002965 sequence 7'
        self.assertEqual((info.status, info.error, warned), (AHStatus.AUTH_FAILED, error, [error]))

    def test_an_icv_length_override(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        sa = association(icv_length=12)
        self.assertEqual(sa.icv_length, 12)
        info, _ = self.parse(self.sealed(length=12), sa)
        self.assertIs(info.status, AHStatus.VERIFIED)

    def test_truncated(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus

        short = 'AH: ICV too short: 12 octets, shorter than the 16-octet ICV the security association declares'
        cut = 'AH: packet too short: fewer octets captured than the ICV covers'
        for packet, error in ((self.sealed(**SEAL_SHA1), short), (self.sealed()[:-4], cut)):
            with self.subTest(error=error):
                info, warned = self.parse(packet, association())
                self.assertEqual((info.status, info.error, warned), (AHStatus.TRUNCATED, error, [error]))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SequenceTests(unittest.TestCase):
    """The high-order bits of an Extended Sequence Number follow what the ICV covers."""

    def test_extended_sequence_numbers(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        total = 20 + 28 + len(BODY)
        cases = (
            # Appendix B2.2 Case A, the packet within the window's subspace, and above it
            ((2 << 32) | 100, 120, 2),
            ((2 << 32) | 0xFFFFFFF0, 3, 3),
            # Case B, the window spanning into the previous subspace
            ((2 << 32) | 10, 0xFFFFFFFE, 1),
        )
        for top, low, high in cases:
            with self.subTest(top=top, low=low):
                full = (high << 32) | low
                sa = association(esn=True, seq=top)
                packet = ipv4(seal(view4(total), BODY, seq=low, high=high.to_bytes(4, 'big')) + BODY)
                _, infos, _ = parse(IPv4, packet, sa)
                self.assertEqual((infos[0].status, infos[0].esn), (AHStatus.VERIFIED, full))
                self.assertEqual(sa.seq, max(top, full))

        # the high-order bits left out, the ICV does not verify, and T stays put
        sa = association(esn=True, seq=(2 << 32) | 100)
        packet = ipv4(seal(view4(total), BODY, seq=120) + BODY)
        _, infos, _ = parse(IPv4, packet, sa)
        self.assertEqual((infos[0].status, infos[0].esn), (AHStatus.AUTH_FAILED, (2 << 32) | 120))
        self.assertEqual(sa.seq, (2 << 32) | 100)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class KnownAnswerTests(unittest.TestCase):
    """Packets an implementation other than pcapkit sealed."""

    def test_scapy(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for klass, packet, sa in ((IPv4, SCAPY_V4, association(0x1234)),
                                  (IPv6, SCAPY_V6, association(0x99, **SHA1))):
            with self.subTest(klass=klass.__name__):
                _, infos, warned = parse(klass, packet, sa)
                self.assertEqual((infos[0].status, warned), (AHStatus.VERIFIED, []))

    @unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
    def test_aes_cmac_96(self) -> None:
        """RFC 4494's AES-CMAC-96, computed by cryptography."""
        from cryptography.hazmat.primitives import cmac
        from cryptography.hazmat.primitives.ciphers import algorithms

        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        key = bytes(range(16))
        total = 20 + 24 + len(BODY)
        mac = cmac.CMAC(algorithms.AES(key))
        mac.update(view4(total) + ah(bytes(12)) + BODY)
        packet = ipv4(ah(mac.finalize()[:12]) + BODY, ttl=5)
        _, infos, warned = parse(IPv4, packet, association(integrity='AES_CMAC_96', integrity_key=key))
        self.assertEqual((infos[0].status, warned), (AHStatus.VERIFIED, []))

    def test_aes_cmac_96_without_cryptography(self) -> None:
        from pcapkit.corekit import ipsec
        from pcapkit.protocols.internet.ah.protocol import AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        reason = ("AH: unavailable integrity algorithm: 'AUTH_AES_CMAC_96' needs the optional "
                  '"cryptography" dependency, which is not installed')
        packet = ipv4(ah(bytes(12)) + BODY)
        with mock.patch.object(ipsec, '_CMAC', None):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                sa = association(integrity='AES_CMAC_96', integrity_key=bytes(16))
            self.assertEqual([str(item.message) for item in caught],
                             [f'{reason} (pip install pypcapkit[crypto]); AH ICVs for SPI 0x00002965 '
                              f'will be reported as unsupported'])
            _, infos, warned = parse(IPv4, packet, sa)
            with self.assertRaises(ProtocolError) as ctx:
                sa.compute_icv(b'message', 7)
        expected = f'{reason} (pip install pypcapkit[crypto])'
        self.assertEqual((infos[0].status, infos[0].error, warned), (AHStatus.UNSUPPORTED, expected, [expected]))
        self.assertEqual(str(ctx.exception), reason)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AssociationTests(unittest.TestCase):
    """``AHAssociation`` and ``AHContext``."""

    def test_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'spi': -1}, 'AH: invalid SPI: -1'),
            ({'spi': 1 << 32}, 'AH: invalid SPI: 4294967296'),
            ({'window': 0}, 'AH: invalid window: 0 packets is outside 1 to 2**31 (RFC 4302 Appendix B2)'),
            ({'window': (1 << 31) + 1}, 'AH: invalid window: 2147483649 packets is outside 1 to 2**31 '
                                        '(RFC 4302 Appendix B2)'),
            ({'destination': True}, 'AH: invalid destination: must not be a bool, not True -- pass '
                                    'int(True) if the numeric value is what is wanted'),
            ({'integrity': 'NONE', 'integrity_key': b''},
             "AH: invalid integrity algorithm: AH must be used with an integrity algorithm "
             "(RFC 7296 s3.3.3), not 'NONE'"),
            ({'integrity': 'NOPE'}, "AH: unknown integrity algorithm: 'NOPE'"),
            ({'integrity': 'AES_CMAC_96', 'integrity_key': bytes(15)},
             'AH: invalid integrity key: AUTH_AES_CMAC_96 needs a 16-octet key, got 15 octets'),
            ({'icv_length': 0}, 'AH: invalid ICV length: 0'),
            ({'seq': 1 << 32}, 'AH: invalid sequence number: 4294967296 does not fit in 32 bits'),
            ({'seq': 1 << 64, 'esn': True},
             'AH: invalid sequence number: 18446744073709551616 does not fit in 64 bits'),
        )
        for kwargs, error in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(ProtocolError) as ctx:
                association(**kwargs)
            self.assertEqual(str(ctx.exception), error)
        with self.assertRaises(ProtocolError) as ctx:
            association(integrity='AES_XCBC_96')
        self.assertTrue(str(ctx.exception).startswith(
            "AH: unsupported integrity algorithm: 'AUTH_AES_XCBC_96'; pcapkit implements "))

    def test_accepted(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        self.assertEqual(association(window=1 << 31).window, 1 << 31)
        self.assertEqual(association(seq=(1 << 64) - 1, esn=True).seq, (1 << 64) - 1)
        with self.assertWarns(ProtocolWarning) as ctx:
            sa = association(integrity_key=bytes(31))
        self.assertEqual(str(ctx.warning), 'AH: invalid integrity key: AUTH_HMAC_SHA2_256_128 expects a '
                                           '32-octet key, got 31 octets; the ICV will very likely fail to verify')
        self.assertEqual(sa.integrity_key, bytes(31))

    def test_matches(self) -> None:
        exact, wildcard = association(5), association(None)
        pinned = association(5, destination='192.0.2.1')
        here, there = ipaddress.ip_address('192.0.2.1'), ipaddress.ip_address('192.0.2.2')
        self.assertEqual((exact.matches(5), exact.matches(6), wildcard.matches(6)), (2, -1, 0))
        self.assertEqual((pinned.matches(5, here), pinned.matches(5, there), pinned.matches(5)), (3, -1, 2))

    def test_the_sequence_number(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        plain, esn = association(), association(esn=True, seq=(1 << 32) | 5)
        self.assertEqual((plain.extend(5), esn.extend(9)), (5, (1 << 32) | 9))
        for sa in (plain, esn):
            with self.subTest(esn=sa.esn), self.assertRaises(ProtocolError) as ctx:
                sa.extend(1 << 32)
            self.assertEqual(str(ctx.exception), 'AH: invalid sequence number: 4294967296 does not fit in 32 bits')
        plain.advance(10)
        plain.advance(3)
        self.assertEqual(plain.seq, 10)
        with self.assertRaises(ProtocolError):
            plain.advance(1 << 32)

        # the high-order bits follow the message (RFC 4302 s3.3.3.2.2)
        full = (1 << 32) | 9
        self.assertEqual(esn.compute_icv(b'message', full),
                         hmac.new(KEY, b'message' + bytes([0, 0, 0, 1]), 'sha256').digest()[:16])
        self.assertEqual(plain.compute_icv(b'message', 9), hmac.new(KEY, b'message', 'sha256').digest()[:16])

    def test_context(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHContext
        from pcapkit.utilities.exceptions import ProtocolError

        wildcard, exact, again = association(None), association(5), association(5)
        context = AHContext(wildcard, exact, again)
        self.assertEqual(AHContext.protocol(), ('AH',))
        self.assertEqual(context.associations, (wildcard, exact, again))
        # the exact SPI before the wildcard, and the first of equals
        self.assertIs(context.match(5), exact)
        self.assertIs(context.match(6), wildcard)
        self.assertIsNone(AHContext(exact).match(6))
        with self.assertRaises(ProtocolError) as ctx:
            context.register(1)  # type: ignore[arg-type]
        self.assertEqual(str(ctx.exception), 'AH: not a security association: 1')

    def test_repr(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHContext

        self.assertEqual(repr(association(5)), '<AHAssociation spi=0x00000005 integrity=AUTH_HMAC_SHA2_256_128 '
                                               'icv=16>')
        self.assertEqual(repr(association(None, destination='192.0.2.1', **SHA1)),
                         '<AHAssociation spi=any integrity=AUTH_HMAC_SHA1_96 icv=12 dst=192.0.2.1>')
        self.assertEqual(repr(AHContext(association(5), association(None))), '<AHContext associations=2>')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IPsecModuleTests(unittest.TestCase):
    """``pcapkit.corekit.ipsec``, which ESP and AH share."""

    def test_split_sequence(self) -> None:
        from pcapkit.corekit.ipsec import split_sequence
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(split_sequence(5, esn=False, alias='X'), (bytes([0, 0, 0, 5]), b''))
        self.assertEqual(split_sequence((2 << 32) | 5, esn=True, alias='X'),
                         (bytes([0, 0, 0, 5]), bytes([0, 0, 0, 2])))
        for seq, esn, bits in ((-1, False, 32), (1 << 32, False, 32), (1 << 64, True, 64)):
            with self.subTest(seq=seq, esn=esn), self.assertRaises(ProtocolError) as ctx:
                split_sequence(seq, esn=esn, alias='X')
            self.assertEqual(str(ctx.exception), f'X: invalid sequence number: {seq!r} does not fit in {bits} bits')

    def test_integrity_suite(self) -> None:
        from pcapkit.corekit.ipsec import IntegritySuite
        from pcapkit.utilities.exceptions import ProtocolError

        none, sha1 = IntegritySuite.get('NONE', alias='X'), IntegritySuite.get('HMAC-SHA1-96', alias='X')
        # RFC 4868's spelling, read for SHA-1 too
        self.assertIs(IntegritySuite.get('HMAC-SHA-1-96', alias='X'), sha1)
        self.assertIsNone(none.check_key(b'any', alias='X'))
        self.assertIsNone(sha1.unavailable(alias='X'))
        self.assertEqual(sha1.compute(b'm', key=SHA1_KEY, length=12, alias='X'),
                         hmac.new(SHA1_KEY, b'm', 'sha1').digest()[:12])
        with self.assertRaises(ProtocolError) as ctx:
            none.compute(b'm', key=b'', length=0, alias='X')
        self.assertEqual(str(ctx.exception), "X: integrity algorithm computes no ICV: 'NONE'")

    def test_the_cmac_loader(self) -> None:
        from pcapkit.corekit import ipsec

        # a None entry makes the import raise ImportError, as an absent package does
        absent = {name: None for name in list(sys.modules) if name.startswith('cryptography.')}
        absent['cryptography'] = None
        with mock.patch.object(ipsec, '_CMAC', NotImplemented), mock.patch.dict(sys.modules, absent):
            self.assertIsNone(ipsec._load_cmac())  # pylint: disable=protected-access
            self.assertIsNone(ipsec._CMAC)  # pylint: disable=protected-access
        if HAS_CRYPTO:
            with mock.patch.object(ipsec, '_CMAC', NotImplemented):
                loaded = ipsec._load_cmac()  # pylint: disable=protected-access
                self.assertIs(ipsec._load_cmac(), loaded)  # pylint: disable=protected-access
            self.assertEqual(loaded[0].__name__, 'cryptography.hazmat.primitives.cmac')


if __name__ == '__main__':
    unittest.main()
