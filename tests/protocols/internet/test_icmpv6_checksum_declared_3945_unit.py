# -*- coding: utf-8 -*-
"""ICMPv6 checks its checksum through ``__checksum__``.

GitHub issue #3945 (item 4) moves ICMPv6 onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour: the
checksum covers the whole message behind the pseudo-header (RFC 4443 section 2.3),
whose destination is a Routing header's final one (RFC 8200 section 8.1). Every layer
``verify_upper`` checks then declares one, so the IP layer reads the declaration
itself rather than a ``_verify_pseudo_checksum`` method.

"""
from __future__ import annotations

import dataclasses
import ipaddress
import unittest
import warnings
from unittest import mock

from tests.foundation import _roundtrip as wire

#: Test tier (#1958): hand-built parse and make cases, no capture.
__tier__ = 'ALL'

SRC6, DST6 = ipaddress.ip_address('2001:db8::1'), ipaddress.ip_address('2001:db8::2')
#: The address a Type 2 Routing header routes to last (RFC 6275 section 6.4).
HOME = ipaddress.ip_address('2001:db8:7::9')
SRC4, DST4 = ipaddress.ip_address('192.0.2.1'), ipaddress.ip_address('198.51.100.2')
#: An Echo Request, its checksum left out.
ECHO = bytes.fromhex('80000000' '12340001') + b'probe'


def pseudo6(dst: object, length: int) -> bytes:
    """An IPv6 pseudo-header from SRC6 (RFC 8200 section 8.1)."""
    return SRC6.packed + dst.packed + length.to_bytes(4, 'big') + bytes([0, 0, 0, 58])


def pseudo4(length: int) -> bytes:
    """An IPv4 pseudo-header from SRC4 to DST4 (RFC 768)."""
    return SRC4.packed + DST4.packed + bytes([0, 58]) + length.to_bytes(2, 'big')


def summed(prefix: bytes, message: bytes = ECHO) -> bytes:
    """``message`` with its checksum computed behind ``prefix``."""
    return message[:2] + wire.checksum(prefix + message).to_bytes(2, 'big') + message[4:]


def ipv6(nxt: int, payload: bytes) -> bytes:
    """An IPv6 packet from SRC6 to DST6."""
    return (b'\x60\x00\x00\x00' + len(payload).to_bytes(2, 'big') + bytes([nxt, 64])
            + SRC6.packed + DST6.packed + payload)


def ipv4(proto: int, payload: bytes) -> bytes:
    """An IPv4 packet from SRC4 to DST4."""
    head = bytearray(b'\x45\x00' + (20 + len(payload)).to_bytes(2, 'big') + bytes(4) + bytes([64, proto])
                     + bytes(2) + SRC4.packed + DST4.packed)
    head[10:12] = wire.checksum(bytes(head)).to_bytes(2, 'big')
    return bytes(head) + payload


def ah(payload: bytes) -> bytes:
    """An Authentication Header with a 96-bit ICV, carrying ICMPv6 (RFC 4302 section 2)."""
    return bytes([58, 4, 0, 0]) + (0x1234).to_bytes(4, 'big') + (1).to_bytes(4, 'big') + bytes(12) + payload


class DeclaredChecksumTests(unittest.TestCase):
    """ICMPv6's declaration is what the IP layers and ``make()`` read."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import INTERNET, Checksum
        from pcapkit.protocols.internet.ah.protocol import AH
        from pcapkit.protocols.internet.icmpv6 import protocol
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Checksum, self.INTERNET, self.Status, self.config = Checksum, INTERNET, ChecksumStatus, config
        self.protocol = protocol
        self.ProtocolError = ProtocolError
        self.AH, self.ICMPv6, self.IPv4, self.IPv6, self.IPv6_Route = AH, ICMPv6, IPv4, IPv6, IPv6_Route
        self.MH, self.Ethernet, self.IP_Pseudo, self.ChecksumWarning = MH, Ethernet, IP_Pseudo, ChecksumWarning

    def parse(self, klass: type, octets: bytes, *, verify: bool = True) -> 'tuple[object, object, list[str]]':
        """``octets`` parsed: the layer, its ICMPv6 layer's status, and the checksum warnings."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            top = klass(octets)
        layer = top.payload
        while isinstance(layer, self.AH):
            layer = layer.payload
        self.assertIsInstance(layer, self.ICMPv6)
        return top, layer.info.get('checksum_status'), [
            str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def build(self, outer: 'object' = None, **fields: object) -> bytes:
        """An Echo Request built under CHECKSUM_COMPUTE, as the payload of ``outer`` if given."""
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', True):
            echo = self.ICMPv6.from_fields(type=128, body=ECHO[4:], **fields)
            return bytes(echo.data if outer is None else outer(echo).data)

    def test_declares_its_checksum(self) -> None:
        spec = vars(self.ICMPv6).get('__checksum__')
        self.assertIsInstance(spec, self.Checksum)
        self.assertEqual((spec.field, spec.algorithm, spec.pseudo, spec.absent, spec.offload, spec.read, spec.make),
                         ('checksum', self.INTERNET, True, False, (), self.protocol._read_cover,
                          self.protocol._make_cover))

    def test_verified_under_its_flag(self) -> None:
        good = summed(pseudo6(DST6, len(ECHO)))
        bad = good[:2] + bytes(octet ^ 0x5A for octet in good[2:4]) + good[4:]
        warning = (f'ICMPv6: checksum {int.from_bytes(bad[2:4], "big"):#06x} is wrong; '
                   f'{int.from_bytes(good[2:4], "big"):#06x} expected')
        cases = (
            (True, good, (self.Status.VALID, [])),
            (True, bad, (self.Status.INVALID, [warning])),
            (False, bad, (None, [])),
        )
        for verify, message, expected in cases:
            with self.subTest(verify=verify, message=message.hex()):
                _, *outcome = self.parse(self.IPv6, ipv6(58, message), verify=verify)
                self.assertEqual(tuple(outcome), expected)

    def test_computed_under_its_flag(self) -> None:
        pseudo = self.IP_Pseudo.from_fields(src=SRC6, dst=DST6, protocol=58, upper_length=0)
        for compute in (False, True):
            with self.subTest(compute=compute), mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
                made = self.ICMPv6.from_fields(type=128, body=ECHO[4:], pseudo=pseudo)
                alone = self.ICMPv6.from_fields(type=128, body=ECHO[4:])
                given = self.ICMPv6.from_fields(type=128, body=ECHO[4:], checksum=b'\x12\x34', pseudo=pseudo)
                # NOTE: The pseudo-header carries the message's own length, not the zero it was given.
                self.assertEqual((made.data, made._checksum_pending),
                                 (summed(pseudo6(DST6, len(ECHO))) if compute else ECHO, False))
                self.assertEqual((alone.data, alone._checksum_pending), (ECHO, compute))
                self.assertEqual((given.data[2:4], given._checksum_pending), (b'\x12\x34', False))

    def test_a_routing_header_gives_the_final_destination(self) -> None:
        def routed(message: bytes) -> bytes:
            return ipv6(43, bytes([58, 2, 2, 1]) + bytes(4) + HOME.packed + message)

        self.assertEqual(self.parse(self.IPv6, routed(summed(pseudo6(HOME, len(ECHO)))))[1:],
                         (self.Status.VALID, []))
        self.assertEqual(self.parse(self.IPv6, routed(summed(pseudo6(DST6, len(ECHO)))))[1], self.Status.INVALID)
        built = self.build(lambda echo: self.IPv6.from_fields(
            src=SRC6, dst=DST6, next=43, payload=self.IPv6_Route.from_fields(
                next=58, type=2, seg_left=1, data=bytes(4) + HOME.packed, payload=echo)))
        self.assertEqual(built[64:], summed(pseudo6(HOME, len(ECHO))))

    def test_a_compact_routing_header_gives_no_destination(self) -> None:
        # NOTE: A CRH-16's SIDs name CRH-FIB entries, which hold the addresses (RFC 9631 section 4), so
        # with segments left the final destination of RFC 8200 section 8.1 is in no field of the packet.
        def routed(seg_left: int) -> bytes:
            crh = bytes([58, 0, 5, seg_left]) + (0x0011).to_bytes(2, 'big') + (0x0022).to_bytes(2, 'big')
            return ipv6(43, crh + summed(pseudo6(DST6, len(ECHO))))

        top, status, messages = self.parse(self.IPv6, routed(1))
        self.assertEqual((status, messages), (self.Status.NO_PSEUDO_HEADER, []))
        with self.assertRaisesRegex(self.ProtocolError, r'is in the CRH-FIB, not the packet'):
            self.IP_Pseudo.from_fields(ip=top)
        self.assertEqual(self.IP_Pseudo.from_fields(ip=top, dst=HOME).dst, HOME)
        # NOTE: With none left the packet is at its final destination, the IPv6 header's (RFC 8200 section 8.1).
        self.assertEqual(self.parse(self.IPv6, routed(0))[1:], (self.Status.VALID, []))

    def test_behind_an_authentication_header(self) -> None:
        cases = (
            (self.IPv6, ipv6(51, ah(summed(pseudo6(DST6, len(ECHO))))), 64,
             lambda echo: self.IPv6.from_fields(src=SRC6, dst=DST6, next=51, payload=self.AH.from_fields(
                 next=58, spi=0x1234, seq=1, icv=bytes(12), payload=echo))),
            # NOTE: Behind IPv4 there is no pseudo-header to verify or compute over (#4160).
            (self.IPv4, ipv4(51, ah(ECHO)), 44,
             lambda echo: self.IPv4.from_fields(src=SRC4, dst=DST4, protocol=51, payload=self.AH.from_fields(
                 next=58, spi=0x1234, seq=1, icv=bytes(12), payload=echo))),
        )
        for klass, octets, start, outer in cases:
            with self.subTest(klass.__name__):
                status = self.Status.VALID if klass is self.IPv6 else self.Status.NO_PSEUDO_HEADER
                self.assertEqual(self.parse(klass, octets)[1:], (status, []))
                self.assertEqual(self.build(outer)[start:], octets[start:])

    def test_ipv4_gives_no_pseudo_header(self) -> None:
        # NOTE: RFC 4443 section 2.3 defines none over IPv4, so nothing is verified or computed (#4160).
        for message in (summed(pseudo4(len(ECHO))), summed(pseudo6(DST6, len(ECHO))), ECHO):
            with self.subTest(message=message.hex()):
                self.assertEqual(self.parse(self.IPv4, ipv4(58, message))[1:], (self.Status.NO_PSEUDO_HEADER, []))
        built = self.build(lambda echo: self.IPv4.from_fields(src=SRC4, dst=DST4, protocol=58, payload=echo))
        self.assertEqual(built[20:], ECHO)

    def test_a_cut_message_is_truncated_and_rebuilds(self) -> None:
        packet = ipv6(58, summed(pseudo6(DST6, len(ECHO))))
        for cut in range(44, len(packet) + 1):
            with self.subTest(cut=cut):
                top, status, messages = self.parse(self.IPv6, packet[:cut])
                expected = self.Status.VALID if cut == len(packet) else self.Status.TRUNCATED
                self.assertEqual((status, messages), (expected, []))
                self.assertEqual(self.IPv6.from_data(top.info).data, packet[:cut])

    def test_the_ip_layer_reads_the_declaration(self) -> None:
        octets = ipv6(58, summed(pseudo6(DST6, len(ECHO))))
        spec = vars(self.ICMPv6)['__checksum__']
        # NOTE: A read hook giving no verdict shows the IP layer verifies through the declaration;
        # one over no pseudo-header is left to its layer's own read(), which ICMPv6's skips.
        for pseudo, expected in ((True, self.Status.NOT_COMPUTED), (False, None)):
            stub = dataclasses.replace(spec, pseudo=pseudo, read=lambda *args: self.Status.NOT_COMPUTED)
            with self.subTest(pseudo=pseudo), mock.patch.object(self.ICMPv6, '__checksum__', stub):
                self.assertEqual(self.parse(self.IPv6, octets)[1], expected)

    def test_a_pseudo_header_naming_another_layer_gives_none(self) -> None:
        # NOTE: The walk ends at the Mobility Header, whose pseudo-header names it rather than
        # the ICMPv6 message it carries (RFC 6275 section 6.1.1).
        mh = self.MH.from_fields(next=58, pseudo=self.IP_Pseudo.from_fields(src=SRC6, dst=DST6, protocol=135,
                                                                            upper_length=0)).data
        octets = ipv6(135, bytes(mh) + summed(pseudo6(DST6, len(ECHO))))
        self.assertEqual(self.parse(self.IPv6, octets)[1:], (self.Status.NO_PSEUDO_HEADER, []))

    def test_a_layer_declaring_none_is_left_alone(self) -> None:
        # NOTE: A protocol with no dissector is kept as Raw, which declares no checksum.
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', True):
            frame = self.Ethernet(wire.ethernet(ipv4(253, b'payload'), 0x0800))
        self.assertEqual((type(frame.payload).__name__, type(frame.payload.payload).__name__), ('IPv4', 'Raw'))


if __name__ == '__main__':
    unittest.main()
