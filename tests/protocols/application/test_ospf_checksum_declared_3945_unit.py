# -*- coding: utf-8 -*-
"""OSPFv1 and OSPFv2 check their checksums through ``__checksum__``.

GitHub issue #3945 (item 4) moves the two onto the declaration of their family base,
:class:`~pcapkit.protocols.application.ospf.protocol.OSPF`, with no change in
behaviour. The checksum covers the packet, to its Packet Length, but the 8-octet
Authentication field, with no pseudo-header (RFC 1131 Section A.2, RFC 2328 Appendix
A.3.1), and OSPFv2's cryptographic authentication leaves it unused (RFC 2328 Appendix
D.4.3). The scapy cases are in ``test_ospf_checksum_2475_unit``; this module pins the
declaration under each flag, for each AuType, at each Packet Length and cut at every
octet. Its checksums are summed here, not by :mod:`pcapkit`.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from unittest import mock

#: Test tier (#1958): hand-built parse and make cases of the declaration, no capture.
__tier__ = 'ALL'

#: A Hello body (RFC 2328 Appendix A.3.2), of an odd length so the sum pads it.
BODY = bytes.fromhex('ffffff00000a020100000028c000020100000000c000020203')

#: The 8-octet Authentication field for each AuType: none, a simple password, and
#: OSPFv2's cryptographic data, Key ID 7, a 16-octet digest and sequence 0x01020304.
AUTH = {0: bytes(8), 1: b'secret!!', 2: bytes.fromhex('0000071001020304')}


def internet(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def covered(packet: bytes, length: int) -> bytes:
    """What the checksum covers: to the Packet Length, at least the header, but the Authentication field."""
    return packet[:16] + packet[24:max(length, 24)]


def ospf(version: int, autype: int = 0, checksum: 'int | str' = 'good', length: 'int | None' = None,
         trailer: bytes = b'') -> bytes:
    """An OSPF packet carrying :data:`BODY`; its Packet Length is the header and the body by default."""
    length = 24 + len(BODY) if length is None else length
    head = struct.pack('!BBH4s4s', version, 1, length, bytes((10, 0, 0, 1)), bytes((0, 0, 0, 1)))
    packet = head + bytes(2) + struct.pack('!H', autype) + AUTH[autype] + BODY + trailer
    value = internet(covered(packet, length)) if checksum == 'good' else checksum
    return packet[:12] + struct.pack('!H', value) + packet[14:]


def ipv4(payload: bytes, *, mf: bool = False) -> bytes:
    """An IPv4 datagram of protocol 89 carrying ``payload``, its header checksum right."""
    head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0x2000 if mf else 0, 64, 89, 0,
                       bytes((192, 0, 2, 1)), bytes((224, 0, 0, 5)))
    return head[:10] + internet(head).to_bytes(2, 'big') + head[12:] + payload


class DeclaredChecksumTests(unittest.TestCase):
    """The family base's declaration is what OSPFv1's and OSPFv2's ``read()`` and ``make()`` check."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import INTERNET
        from pcapkit.protocols.application.ospf.protocol import OSPF
        from pcapkit.protocols.application.ospfv1.protocol import OSPFv1
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Status, self.INTERNET, self.ChecksumWarning, self.config = ChecksumStatus, INTERNET, ChecksumWarning, config
        self.OSPF, self.OSPFv1, self.OSPFv2, self.OSPFv3, self.IPv4 = OSPF, OSPFv1, OSPFv2, OSPFv3, IPv4

    def outcome(self, data: bytes, *, verify: bool = True, ip: bool = False) -> 'tuple[object, list[str]]':
        """The ``checksum_status`` and checksum warnings a parse of ``data`` gives, or what it raised."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                layer = self.IPv4(data).payload if ip else self.OSPF(data)
                status = layer.info.get('checksum_status')
            except Exception as error:  # pylint: disable=broad-except
                status = f'raised {type(error).__name__}'
        return status, [str(item.message) for item in caught if issubclass(item.category, self.ChecksumWarning)]

    def make(self, klass: type, *, compute: bool = True, **fields: object) -> bytes:
        """The octets ``klass`` builds from ``fields``."""
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            return klass(payload=BODY, **fields).data

    def test_the_declaration(self) -> None:
        spec = self.OSPF.__checksum__
        self.assertEqual((spec.field, spec.algorithm, spec.pseudo, spec.absent, spec.offload),
                         ('checksum', self.INTERNET, False, False, ()))
        self.assertIs(self.OSPFv1.__checksum__, spec)
        self.assertIs(self.OSPFv2.__checksum__, spec)
        # NOTE: OSPFv3's covers the IPv6 pseudo-header instead (RFC 5340 Appendix A.3.1).
        self.assertIsNot(self.OSPFv3.__checksum__, spec)
        self.assertTrue(self.OSPFv3.__checksum__.pseudo)

    def test_each_value_under_each_flag(self) -> None:
        for version in (1, 2):
            good = internet(covered(ospf(version, checksum=0), 24 + len(BODY)))
            for checksum, status in (('good', self.Status.VALID), (good ^ 0x5A5A, self.Status.INVALID),
                                     (0, self.Status.INVALID)):
                data = ospf(version, checksum=checksum)
                for ip in (False, True):
                    with self.subTest(version=version, checksum=checksum, ip=ip):
                        found, warned = self.outcome(ipv4(data) if ip else data, ip=ip)
                        self.assertEqual(found, status)
                        wrong = int.from_bytes(data[12:14], 'big')
                        self.assertEqual(warned, [] if status is self.Status.VALID else
                                         [f'OSPFv{version}: checksum {wrong:#06x} is wrong; {good:#06x} expected'])
                        self.assertEqual(self.outcome(ipv4(data) if ip else data, verify=False, ip=ip), (None, []))

    def test_a_first_fragment_is_checked_whole(self) -> None:
        for version in (1, 2):
            with self.subTest(version=version):
                self.assertEqual(self.outcome(ipv4(ospf(version), mf=True), ip=True), (self.Status.VALID, []))

    def test_cryptographic_authentication_leaves_it_unused(self) -> None:
        # NOTE: OSPFv2's alone (RFC 2328 Appendix D.4.3); OSPFv1 defines no AuType 2 and still checks it.
        data = ospf(2, autype=2, checksum=0x1234, trailer=bytes(16))
        self.assertEqual(self.outcome(data), (self.Status.NOT_COMPUTED, []))
        self.assertEqual(self.outcome(ospf(1, autype=2, checksum=0x1234))[0], self.Status.INVALID)
        self.assertEqual(self.outcome(ospf(1, autype=2))[0], self.Status.VALID)
        for autype in (0, 1):
            with self.subTest(autype=autype):
                self.assertEqual(self.outcome(ospf(2, autype=autype)), (self.Status.VALID, []))

    def test_each_packet_length(self) -> None:
        # NOTE: Short of the header, the sum covers the header; past the data, the data is cut;
        # short of the data, the octets past it, a digest among them, are left out.
        size = 24 + len(BODY)
        for version in (1, 2):
            for length, status in ((0, self.Status.VALID), (10, self.Status.VALID), (24, self.Status.VALID),
                                   (size - 3, self.Status.VALID), (size + 6, self.Status.TRUNCATED)):
                with self.subTest(version=version, length=length):
                    self.assertEqual(self.outcome(ospf(version, length=length, trailer=b'\xab\xcd'))[0], status)

    def test_cut_at_every_octet(self) -> None:
        for version in (1, 2):
            data = ospf(version)
            for cut in range(1, len(data)):
                with self.subTest(version=version, cut=cut):
                    self.assertEqual(self.outcome(data[:cut]), (self.Status.TRUNCATED, []))
            self.assertEqual(self.outcome(b'')[0], 'raised ProtocolError')
        # NOTE: Once the AuType is read, cryptographic authentication leaves a cut unchecked too.
        data = ospf(2, autype=2, trailer=bytes(16))
        for cut in range(16, len(data)):
            with self.subTest(autype=2, cut=cut):
                self.assertEqual(self.outcome(data[:cut]), (self.Status.NOT_COMPUTED, []))

    def test_a_cut_before_the_version(self) -> None:
        # NOTE: A length of zero cuts the packet before its Version: OSPFv2 then records no
        # status, while OSPFv1 still checks and finds what it covers uncaptured.
        for klass, status in ((self.OSPFv1, self.Status.TRUNCATED), (self.OSPFv2, None)):
            with self.subTest(klass=klass.__name__), mock.patch.object(self.config, 'CHECKSUM_VERIFY', True):
                self.assertEqual(klass(ospf(int(klass.__name__[-1])), 0).info.get('checksum_status'), status)

    def test_make_computes_it(self) -> None:
        for klass, version in ((self.OSPFv1, 1), (self.OSPFv2, 2)):
            for autype in (0, 1, 2):
                for length in (None, 0, 30, 80):
                    fields = {'auth_type': autype, 'packet_length': length}
                    if (version, autype) == (2, 2):
                        fields['auth_data'] = {'key_id': 7, 'len': 16, 'seq': 0x01020304}
                    else:
                        fields['auth_data'] = AUTH[autype]
                    with self.subTest(version=version, autype=autype, length=length):
                        data = self.make(klass, **fields)
                        field = int.from_bytes(data[12:14], 'big')
                        if (version, autype) == (2, 2):
                            self.assertEqual(field, 0)
                        else:
                            zeroed = data[:12] + bytes(2) + data[14:]
                            declared = int.from_bytes(data[2:4], 'big')
                            self.assertEqual(field, internet(covered(zeroed, declared)))
                        self.assertEqual(self.make(klass, compute=False, **fields)[12:14], bytes(2))
                        self.assertEqual(self.make(klass, checksum=b'\x12\x34', **fields)[12:14], b'\x12\x34')

    def test_make_then_parse(self) -> None:
        for klass in (self.OSPFv1, self.OSPFv2):
            with self.subTest(klass=klass.__name__):
                self.assertEqual(self.outcome(self.make(klass)), (self.Status.VALID, []))


if __name__ == '__main__':
    unittest.main()
