# -*- coding: utf-8 -*-
"""GRE and L2F check their checksums through ``__checksum__``.

GitHub issue #3945 (item 4) moves the two onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour. GRE's is
the Internet checksum of the frame, header and payload, with no pseudo-header
(:rfc:`2784#section-2.5`); L2F's is the FCS-16 of RFC 1662 Appendix C over the packet
its Length counts (:rfc:`2341#section-4.2.9`). Each is present only with ``C`` set. The
RFC cases are in ``test_gre_checksum_2618_unit`` and ``test_l2f_unit``; this module pins
the declarations under each flag, with the field present and absent, and cut at every
octet. Its checksums are summed here, not by :mod:`pcapkit`.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

#: Test tier (#1958): hand-built parse and make cases of each declaration, no capture.
__tier__ = 'ALL'


def internet(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def fcs16(data: bytes) -> int:
    """The FCS-16 of RFC 1662 Appendix C, bit by bit."""
    fcs = 0xFFFF
    for octet in data:
        fcs ^= octet
        for _ in range(8):
            fcs = (fcs >> 1) ^ 0x8408 if fcs & 1 else fcs >> 1
    return fcs ^ 0xFFFF


def ipv4(payload: bytes, proto: int, *, mf: bool = False) -> bytes:
    """An IPv4 datagram carrying ``payload``, its header checksum right."""
    head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0x2000 if mf else 0, 64, proto, 0,
                       bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2)))
    return head[:10] + internet(head).to_bytes(2, 'big') + head[12:] + payload


#: The datagram GRE carries: IPv4 and UDP, whose data UDP port 9 leaves raw.
DATAGRAM = ipv4(struct.pack('!HHHH', 9, 9, 12, 0) + b'data', 17)


def gre(checksum: 'int | str | None' = 'good') -> bytes:
    """GRE with ``K`` and ``S`` set, carrying :data:`DATAGRAM`; ``C`` clear if ``checksum`` is :data:`None`."""
    extra = struct.pack('>II', 0x11223344, 0x55667788)
    if checksum is None:
        return struct.pack('>HH', 0x3000, 0x0800) + extra + DATAGRAM
    head = struct.pack('>HH', 0xB000, 0x0800)
    value = internet(head + bytes(4) + extra + DATAGRAM) if checksum == 'good' else checksum
    return head + struct.pack('>HH', value, 0) + extra + DATAGRAM


#: An LCP Echo-Request, the PPP frame L2F carries.
FRAME = b'\xff\x03\xc0\x21\x09\x01\x00\x08\x00\x00\x00\x00'


def l2f(checksum: 'int | str | None' = 'good', trailer: bytes = b'') -> bytes:
    """L2F with ``S``, ``F`` and ``K`` set, carrying :data:`FRAME`; ``C`` clear if ``checksum`` is :data:`None`."""
    head = struct.pack('!HBBHH', 0x9001 | 0x4000 | (0x0008 if checksum is not None else 0), 2, 7, 1, 2)
    rest = struct.pack('!HI', 2, 0xDEADBEEF) + bytes(2)
    packet = head + struct.pack('!H', len(head) + 2 + len(rest) + len(FRAME)) + rest + FRAME
    if checksum is None:
        return packet + trailer
    value = fcs16(packet) if checksum == 'good' else checksum
    return packet + int(value).to_bytes(2, 'little') + trailer


class DeclaredChecksumTests(unittest.TestCase):
    """Each declaration is what ``read()`` and ``make()`` check."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import Checksum
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.gre.protocol import GRE
        from pcapkit.protocols.link.l2f.protocol import L2F
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Checksum, self.Status, self.ChecksumWarning = Checksum, ChecksumStatus, ChecksumWarning
        self.config, self.GRE, self.L2F, self.IPv4, self.UDP = config, GRE, L2F, IPv4, UDP

    def outcome(self, parse: 'Callable[[], Any]', name: 'Optional[str]', *,
                verify: bool = True) -> 'tuple[Any, list[str]]':
        """The ``checksum_status`` and checksum warnings ``parse()`` gives, of layer ``name`` or of its info."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                layer = parse()
                info = layer if name is None else (layer if type(layer).__name__ == name else layer[name]).info
                status = info.get('checksum_status')
            except Exception as error:  # pylint: disable=broad-except
                status = f'raised {error!r}'
        return status, [str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def made(self, klass: type, compute: bool, **fields: 'Any') -> 'tuple[bytes, Any]':
        """The octets ``klass`` builds from ``fields``, and the checksum its header holds."""
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            layer = klass.from_fields(**fields)
        return layer.data, layer.__header__.checksum

    def test_each_declares_its_checksum(self) -> None:
        from pcapkit.corekit.checksum.crc import crc16
        from pcapkit.corekit.checksum.internet import internet_checksum

        for klass, compute in ((self.GRE, internet_checksum), (self.L2F, crc16)):
            with self.subTest(klass.__name__):
                spec = vars(klass).get('__checksum__')
                self.assertIsInstance(spec, self.Checksum)
                self.assertEqual((spec.field, spec.algorithm.compute, spec.pseudo, spec.absent, spec.offload),
                                 ('checksum', compute, False, False, ()))

    def test_gre_reads_each_checksum(self) -> None:
        good = gre()
        self.assertNotEqual(good[4], good[5], 'a byte-swapped field would read the same')
        wrong = internet(good[:4] + bytes(2) + good[6:])
        cases = {
            'good': (good, self.Status.VALID, []),
            'bad': (gre(wrong ^ 0x0101), self.Status.INVALID,
                    [f'GRE: checksum {wrong ^ 0x0101:#06x} is wrong; {wrong:#06x} expected']),
            'zero': (gre(0), self.Status.INVALID, [f'GRE: checksum 0x0000 is wrong; {wrong:#06x} expected']),
            'absent': (gre(None), self.Status.NOT_COMPUTED, []),
        }
        for name, (frame, status, messages) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(lambda f=frame: self.GRE(f), 'GRE'), (status, messages))
                self.assertEqual(self.outcome(lambda f=frame: self.GRE(f), 'GRE', verify=False), (None, []))
                packet = ipv4(frame, 47)
                self.assertEqual(self.outcome(lambda p=packet: self.IPv4(p), 'GRE'), (status, messages))
                fragment = ipv4(frame, 47, mf=True)
                self.assertEqual(self.outcome(lambda p=fragment: self.IPv4(p), 'GRE'),
                                 (self.Status.NOT_COMPUTED if name == 'absent' else self.Status.NO_PSEUDO_HEADER, []))

    def test_gre_reads_a_cut_as_truncated_at_every_octet(self) -> None:
        frame = gre()
        # NOTE: On its own, the data ending inside the 16-octet header; behind IPv4, anywhere
        # short of the Total Length.
        for size in range(1, 16):
            with self.subTest(own=size):
                self.assertEqual(self.outcome(lambda: self.GRE(frame[:size]), 'GRE'), (self.Status.TRUNCATED, []))
        packet = ipv4(frame, 47)
        for size in range(20 + 16, len(packet)):
            with self.subTest(ipv4=size):
                self.assertEqual(self.outcome(lambda: self.IPv4(packet[:size]), 'GRE'), (self.Status.TRUNCATED, []))

    def test_gre_verifies_to_the_length_read_is_handed(self) -> None:
        # NOTE: The constructor clamps the data to the length; ``read`` called again does not.
        good, wrong = gre(), gre(0x1234)
        cases = {
            'padded, read to the frame': (good + b'pad', len(good), self.Status.VALID),
            'read past the frame': (good, len(good) + 4, self.Status.TRUNCATED),
            'wrong, read past the frame': (wrong, len(wrong) + 4, self.Status.TRUNCATED),
        }
        for name, (octets, length, status) in cases.items():
            with self.subTest(name):
                layer = self.GRE(octets)
                self.assertEqual(self.outcome(lambda n=length: layer.read(length=n), None), (status, []))

    def test_gre_computes_a_checksum_left_out(self) -> None:
        fields = {'key': 0x11223344, 'sequence_number': 0x55667788, 'payload': DATAGRAM}
        self.assertEqual(self.made(self.GRE, True, checksum_present=True, **fields),
                         (gre(), int.from_bytes(gre()[4:6], 'big')))
        self.assertEqual(self.made(self.GRE, False, checksum_present=True, **fields), (gre(0), 0))
        for compute in (True, False):
            with self.subTest(compute=compute):
                self.assertEqual(self.made(self.GRE, compute, checksum=0x1234, **fields), (gre(0x1234), 0x1234))
                self.assertEqual(self.made(self.GRE, compute, **fields), (gre(None), None))

    def test_l2f_reads_each_checksum(self) -> None:
        good = l2f()
        expected = int.from_bytes(good[-2:], 'little')
        cases = {
            'good': (good, self.Status.VALID, []),
            'trailer': (l2f(trailer=b'pad'), self.Status.VALID, []),
            'bad': (l2f(expected ^ 0x0101), self.Status.INVALID,
                    [f'L2F: checksum {expected ^ 0x0101:#06x} is wrong; {expected:#06x} expected']),
            'zero': (l2f(0), self.Status.INVALID, [f'L2F: checksum 0x0000 is wrong; {expected:#06x} expected']),
            'absent': (l2f(None), self.Status.NOT_COMPUTED, []),
        }
        for name, (packet, status, messages) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outcome(lambda p=packet: self.L2F(p), 'L2F'), (status, messages))
                self.assertEqual(self.outcome(lambda p=packet: self.L2F(p), 'L2F', verify=False), (None, []))
                datagram = struct.pack('!HHHH', 1701, 1701, 8 + len(packet), 0) + packet
                self.assertEqual(self.outcome(lambda d=datagram: self.UDP(d), 'L2F'), (status, messages))

    def test_l2f_reads_a_cut_as_truncated_at_every_octet(self) -> None:
        packet = l2f()
        # NOTE: ``C`` is in the second octet, so the first alone reads as no checksum.
        self.assertEqual(self.outcome(lambda: self.L2F(packet[:1]), 'L2F'), (self.Status.NOT_COMPUTED, []))
        for size in range(2, len(packet)):
            with self.subTest(own=size):
                self.assertEqual(self.outcome(lambda: self.L2F(packet[:size]), 'L2F'), (self.Status.TRUNCATED, []))
        # NOTE: Behind UDP, a cut inside the 16-octet header leaves the payload raw.
        datagram = struct.pack('!HHHH', 1701, 1701, 8 + len(packet), 0) + packet
        for size in range(16, len(packet)):
            with self.subTest(udp=size):
                self.assertEqual(self.outcome(lambda: self.UDP(datagram[:8 + size]), 'L2F'),
                                 (self.Status.TRUNCATED, []))

    def test_l2f_computes_a_checksum_left_out(self) -> None:
        fields = {'protocol': 2, 'sequence': 7, 'mid': 1, 'clid': 2, 'offset': 2, 'key': 0xDEADBEEF,
                  'payload': FRAME}
        expected = int.from_bytes(l2f()[-2:], 'little')
        self.assertEqual(self.made(self.L2F, True, checksum_present=True, **fields), (l2f(), expected))
        # NOTE: Over the packet built, not the trailer, whatever its Length says.
        self.assertEqual(self.made(self.L2F, True, checksum_present=True, trailer=b'pad', **fields),
                         (l2f(trailer=b'pad'), expected))
        octets, value = self.made(self.L2F, True, checksum_present=True, total_length=60, **fields)
        self.assertEqual(value, fcs16(octets[:-2]))
        self.assertEqual(self.made(self.L2F, False, checksum_present=True, **fields), (l2f(0), 0))
        for compute in (True, False):
            with self.subTest(compute=compute):
                self.assertEqual(self.made(self.L2F, compute, checksum=0x1234, **fields), (l2f(0x1234), 0x1234))
                self.assertEqual(self.made(self.L2F, compute, **fields), (l2f(None), None))


if __name__ == '__main__':
    unittest.main()
