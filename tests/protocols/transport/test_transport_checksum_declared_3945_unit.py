# -*- coding: utf-8 -*-
"""TCP, UDP and DCCP check their checksums through ``__checksum__``.

GitHub issue #3945 (item 4) moves the three onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour. This
module drives each declaration through the IP layers and ``make()``, under each
checksum flag, over IPv4, IPv6 and no pseudo-header: TCP's offload values, UDP's
zero (:rfc:`768`, :rfc:`8200#section-8.1`), Length and jumbogram, and DCCP's
Checksum Coverage (:rfc:`4340#section-9.2`). Expected checksums are summed here,
over hand-built pseudo-headers.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from unittest import mock

#: Test tier (#1958): hand-built parse and make cases, no capture.
__tier__ = 'ALL'

SRC4, DST4 = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 2])
SRC6, DST6 = bytes.fromhex('20010db8' + '0' * 23 + '1'), bytes.fromhex('20010db8' + '0' * 23 + '2')

#: Protocol number, and the checksum's offset in the header.
PROTOCOLS = {'TCP': (6, 16), 'UDP': (17, 6), 'DCCP': (33, 6)}


def total(data: bytes) -> int:
    """One's-complement sum of ``data`` in 16-bit words (RFC 1071)."""
    data += b'\x00' * (len(data) % 2)
    value = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while value > 0xFFFF:
        value = (value & 0xFFFF) + (value >> 16)
    return value


def pseudo(version: int, proto: int, length: int) -> bytes:
    """The pseudo-header of RFC 9293 section 3.1, RFC 768 and RFC 8200 section 8.1."""
    if version == 4:
        return SRC4 + DST4 + bytes([0, proto]) + length.to_bytes(2, 'big')
    return SRC6 + DST6 + length.to_bytes(4, 'big') + bytes([0, 0, 0, proto])


def ip(version: int, proto: int, payload: bytes, *, mf: bool = False) -> bytes:
    """An IPv4 or IPv6 packet carrying ``payload``, the IPv4 one a first fragment if ``mf``."""
    if version == 6:
        return struct.pack('!IHBB', 0x60000000, len(payload), proto, 64) + SRC6 + DST6 + payload
    head = bytearray(struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(payload), 1, 0x2000 if mf else 0, 64, proto, 0)
                     + SRC4 + DST4)
    head[10:12] = (~total(bytes(head)) & 0xFFFF).to_bytes(2, 'big')
    return bytes(head) + payload


def segment(name: str, *, cscov: int = 0, payload: bytes = b'hello') -> bytes:
    """A header of ``name`` with a zero checksum, carrying ``payload``; DCCP's a 16-octet DCCP-Data."""
    if name == 'TCP':
        return struct.pack('!HHIIBBHHH', 1234, 80, 1, 2, 5 << 4, 0x18, 1024, 0, 0) + payload
    if name == 'UDP':
        return struct.pack('!HHHH', 1234, 53, 8 + len(payload), 0) + payload
    return struct.pack('!HHBBHBB', 5000, 5001, 4, (3 << 4) | cscov, 0, (2 << 1) | 1, 0) + bytes(5) + b'\x07' + payload


def put(octets: bytes, name: str, field: 'bytes | int') -> bytes:
    """``octets`` with its checksum field set to ``field``."""
    at = PROTOCOLS[name][1]
    value = field if isinstance(field, bytes) else field.to_bytes(2, 'big')
    return octets[:at] + value + octets[at + 2:]


def right(name: str, version: int, octets: bytes, covered: 'int | None' = None, *,
          length: 'int | None' = None) -> int:
    """The checksum of ``octets[:covered]`` behind the pseudo-header carrying ``length``."""
    prefix = pseudo(version, PROTOCOLS[name][0], len(octets) if length is None else length)
    return ~total(prefix + put(octets, name, 0)[:covered]) & 0xFFFF


class DeclaredChecksumTests(unittest.TestCase):
    """Each declaration verifies and computes as the protocol's checksum rules say."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities import config
        from pcapkit.utilities.contextvars import rebuilding
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Status, self.ChecksumWarning, self.config = ChecksumStatus, ChecksumWarning, config
        self.rebuilding = rebuilding
        self.IP = {4: IPv4, 6: IPv6}
        self.IP_Pseudo = IP_Pseudo
        self.classes = {'TCP': TCP, 'UDP': UDP, 'DCCP': DCCP}

    def read(self, octets: bytes, version: int = 4, *, verify: bool = True) -> 'tuple[object, list[str]]':
        """The upper layer of ``octets`` parsed, and the checksum warnings."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            packet = self.IP[version](octets)
        return packet, [str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def status(self, name: str, octets: bytes, version: int = 4, **kwargs: bool) -> 'tuple[object, list[str]]':
        """The checksum status of ``name`` carried in ``octets``, and the checksum warnings."""
        packet, messages = self.read(ip(version, PROTOCOLS[name][0], octets, **kwargs), version)
        return packet[name].info.get('checksum_status'), messages

    def make(self, name: str, version: 'int | None', *, compute: bool = True, **fields: object) -> 'tuple[bytes, bool]':
        """The octets ``name`` builds from ``fields`` over a pseudo-header of ``version``, and its pending flag."""
        given = None if version is None else self.IP_Pseudo.from_fields(
            src=SRC4 if version == 4 else SRC6, dst=DST4 if version == 4 else DST6,
            protocol=PROTOCOLS[name][0], upper_length=0)
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            layer = self.classes[name]()
            schema = layer.make(pseudo=given, **fields)
        return schema.pack(), layer._checksum_pending

    def test_the_flag_gates_verification(self) -> None:
        for name in PROTOCOLS:
            for version in (4, 6):
                octets = segment(name)
                checksum = right(name, version, octets)
                good, bad = put(octets, name, checksum), put(octets, name, checksum ^ 0x5A5A)
                with self.subTest(name=name, version=version):
                    self.assertEqual(self.status(name, good, version), (self.Status.VALID, []))
                    warning = f'{name}: checksum {checksum ^ 0x5A5A:#06x} is wrong; {checksum:#06x} expected'
                    self.assertEqual(self.status(name, bad, version), (self.Status.INVALID, [warning]))
                    packet, messages = self.read(ip(version, PROTOCOLS[name][0], bad), version, verify=False)
                    self.assertEqual((packet[name].info.get('checksum_status'), messages), (None, []))

    def test_what_offload_and_a_zero_leave(self) -> None:
        # NOTE: TCP's zero and partial sum are offload's; UDP's zero is none over IPv4 alone, and DCCP has neither.
        not_computed, invalid = self.Status.NOT_COMPUTED, self.Status.INVALID
        expected = {('TCP', 'zero'): (not_computed, not_computed), ('TCP', 'partial'): (not_computed, not_computed),
                    ('UDP', 'zero'): (not_computed, invalid), ('UDP', 'partial'): (not_computed, not_computed),
                    ('DCCP', 'zero'): (invalid, invalid), ('DCCP', 'partial'): (invalid, invalid)}
        for (name, kind), statuses in expected.items():
            for version, want in zip((4, 6), statuses):
                octets = segment(name)
                field = 0 if kind == 'zero' else total(pseudo(version, PROTOCOLS[name][0], len(octets)))
                with self.subTest(name=name, kind=kind, version=version):
                    status, messages = self.status(name, put(octets, name, field), version)
                    self.assertIs(status, want)
                    self.assertEqual(len(messages), int(want is self.Status.INVALID))

    def test_a_fragment_or_a_cut_gives_no_verdict(self) -> None:
        for name in PROTOCOLS:
            octets = segment(name)
            good = put(octets, name, right(name, 4, octets))
            with self.subTest(name=name):
                self.assertEqual(self.status(name, good, mf=True), (self.Status.NO_PSEUDO_HEADER, []))
                packet, messages = self.read(ip(4, PROTOCOLS[name][0], good)[:-2])
                self.assertEqual((packet[name].info.get('checksum_status'), messages), (self.Status.TRUNCATED, []))

    def test_dccp_verifies_what_its_coverage_gives(self) -> None:
        # NOTE: 16 header octets and 12 of data: CsCov 1 covers the header, 3 eight data octets more,
        # 4 all 28, and 5 runs past them.
        for version in (4, 6):
            for cscov, covered in ((0, None), (1, 16), (3, 24), (4, 28)):
                octets = segment('DCCP', cscov=cscov, payload=b'abcdefghijkl')
                good = put(octets, 'DCCP', right('DCCP', version, octets, covered))
                with self.subTest(version=version, cscov=cscov):
                    self.assertEqual(self.status('DCCP', good, version), (self.Status.VALID, []))
                    if covered is not None and covered < len(good):
                        self.assertEqual(self.status('DCCP', good[:covered] + b'Z' * (len(good) - covered), version),
                                         (self.Status.VALID, []))
                    status, _ = self.status('DCCP', good[:-1] + b'Z', version)
                    self.assertIs(status, self.Status.VALID if covered is not None and covered < 28 else
                                  self.Status.INVALID)
            past = segment('DCCP', cscov=5, payload=b'abcdefghijkl')
            with self.subTest(version=version, cscov=5):
                warning = 'DCCP: checksum coverage 5 runs past the 28 octets of the packet'
                self.assertEqual(self.status('DCCP', past, version), (self.Status.INVALID, [warning]))
                # NOTE: As when an IP layer parses its own construction back.
                token = self.rebuilding.set(True)
                try:
                    self.assertEqual(self.status('DCCP', past, version), (self.Status.INVALID, []))
                finally:
                    self.rebuilding.reset(token)

    def test_the_flag_gates_computation(self) -> None:
        fields = {'TCP': {'srcport': 1234, 'dstport': 80, 'seq_no': 1, 'ack_no': 2, 'ack': True, 'psh': True,
                          'window': 1024, 'payload': b'hello'},
                  'UDP': {'srcport': 1234, 'dstport': 53, 'payload': b'hello'},
                  'DCCP': {'srcport': 5000, 'dstport': 5001, 'type': 2, 'ccval': 3, 'seq': 7,
                           'payload': b'hello'}}
        for name in PROTOCOLS:
            for version in (4, 6):
                built, pending = self.make(name, version, **fields[name])
                with self.subTest(name=name, version=version):
                    self.assertEqual(built, put(built, name, right(name, version, built)))
                    self.assertFalse(pending)
                    self.assertEqual(self.make(name, version, compute=False, **fields[name]),
                                     (put(built, name, 0), False))
                    self.assertEqual(self.make(name, version, checksum=b'\x12\x34', **fields[name]),
                                     (put(built, name, b'\x12\x34'), False))
            with self.subTest(name=name, version=None):
                self.assertEqual(self.make(name, None, **fields[name]), (put(built, name, 0), True))
                self.assertEqual(self.make(name, None, compute=False, **fields[name]), (put(built, name, 0), False))

    def test_udp_computes_over_its_length_field(self) -> None:
        for version in (4, 6):
            with self.subTest(version=version, case='past the octets'):
                built, _ = self.make('UDP', version, srcport=1, dstport=2, payload=b'hello', total_length=17)
                self.assertEqual(built, put(built, 'UDP', right('UDP', version, built, length=17)))
            with self.subTest(version=version, case='a trailer'):
                built, _ = self.make('UDP', version, srcport=1, dstport=2, payload=b'hello', trailer=b'\xde\xad')
                self.assertEqual(built, put(built, 'UDP', right('UDP', version, built, 13, length=13)))
            with self.subTest(version=version, case='a jumbogram'):
                built, _ = self.make('UDP', version, srcport=1, dstport=2, payload=b'hello', total_length=0,
                                     trailer=b'\xde\xad')
                self.assertEqual(built, put(built, 'UDP', right('UDP', version, built, 13, length=13)))
            with self.subTest(version=version, case='a computed zero'):
                head = segment('UDP', payload=b'\x00\x00')
                fill = (0xFFFF - total(pseudo(version, 17, 10) + head)).to_bytes(2, 'big')
                built, _ = self.make('UDP', version, srcport=1234, dstport=53, payload=fill)
                self.assertEqual(built[6:8], b'\xff\xff')

    def test_dccp_computes_over_its_coverage(self) -> None:
        # NOTE: The pseudo-header carries the packet's length whatever the coverage; one reaching
        # the end, or past it, is written as CsCov 0.
        for version in (4, 6):
            for cscov, covered, written in ((0, 28, 0), (1, 16, 1), (3, 24, 3), (4, 28, 0), (5, 28, 0)):
                with self.subTest(version=version, cscov=cscov):
                    built, _ = self.make('DCCP', version, srcport=5000, dstport=5001, type=2, ccval=3, seq=7,
                                         cscov=cscov, payload=b'abcdefghijkl')
                    self.assertEqual(built[5], (3 << 4) | written)
                    self.assertEqual(built, put(built, 'DCCP', right('DCCP', version, built, covered)))


if __name__ == '__main__':
    unittest.main()
