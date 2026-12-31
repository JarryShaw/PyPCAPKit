# -*- coding: utf-8 -*-
"""GitHub issue #4430: OSPFv2's Instance ID, the high octet of the AuType field (RFC 6549 section 2).

* :class:`TestRead` -- a parse reads the Instance ID and an 8-bit AuType, and rebuilds.
* :class:`TestReaders` -- the Authentication, its digest and the checksum follow the 8-bit AuType.
* :class:`TestMake` -- ``make`` takes the Instance ID, defaulting to 0, and an 8-bit AuType.
* :class:`TestMimic` -- Wireshark reads the Instance ID and the AuType as unset; DPKT and Scapy
  read a 16-bit AuType and no Instance ID, on a parse and a construction.

Every case builds its own octets.

"""

import unittest
import warnings
from unittest import mock

from tests._support import mimic

#: Test tier (#1958): parses and builds octets in memory, which do not differ by interpreter.
__tier__ = 'LATEST'

#: A Hello body (RFC 2328 A.3.2).
HELLO = b'\xff\xff\xff\0' + b'\0\x0a' + b'\x02' + b'\x01' + b'\0\0\0\x28' + b'\0' * 8
DIGEST = b'\xab' * 16
SEQ = (7 << 32 | 42).to_bytes(8, 'big')
#: The AuType 2 Authentication field (RFC 2328 D.3), Key ID 1, Auth Data Len 16, sequence number 7.
AUTH2 = b'\0\0\1\x10' + (7).to_bytes(4, 'big')
#: The AuType 3 Authentication field (RFC 7474 section 3), Auth Data Len 24, Key ID 1.
AUTH3 = b'\0\0\0\x18' + (1).to_bytes(4, 'big')


def internet(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += b'\0' * (len(data) % 2)
    total = sum(int.from_bytes(data[i:i + 2], 'big') for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ospf2(instance: int, autype: int, data: bytes, trailer: bytes = b'', checksum: bytes = b'\0\0') -> bytes:
    """An OSPFv2 Hello with the Instance ID ``instance`` and the 8-bit AuType ``autype``."""
    return (bytes([2, 1]) + (24 + len(HELLO)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 4 + checksum
            + bytes([instance, autype]) + data + HELLO + trailer)


def parse(octets: bytes, *, verify: bool = False) -> 'tuple[object, list[str]]':
    """The info ``octets`` parse as, and every warning the parse gives."""
    from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
    from pcapkit.utilities import config

    with mock.patch.object(config, 'CHECKSUM_VERIFY', verify), warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        info = OSPFv2(octets).info
    return info, [str(w.message) for w in caught]


def make(**kwargs: object) -> bytes:
    """The octets a construction of a Hello builds from ``kwargs``."""
    from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return bytes(OSPFv2.from_fields(type=1, router_id='1.1.1.1', payload=HELLO, **kwargs))


class RoundTrip(unittest.TestCase):

    def assertRoundTrips(self, info: object, octets: bytes) -> None:
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            for given in (info, info.to_dict()):  # type: ignore[attr-defined]
                self.assertEqual(bytes(OSPFv2.from_data(given)), octets)


class TestRead(RoundTrip):

    def test_instance_id_and_autype(self) -> None:
        for instance in (0, 1, 2, 127, 255):
            for autype, data in ((0, bytes(8)), (1, b'secret!!')):
                with self.subTest(instance=instance, autype=autype):
                    octets = ospf2(instance, autype, data)
                    info, caught = parse(octets)
                    self.assertEqual((info.instance_id, info.autype, info.auth), (instance, autype, data))
                    self.assertEqual(caught, [])
                    self.assertRoundTrips(info, octets)

    def test_unassigned_autype_is_8_bits(self) -> None:
        info, _ = parse(ospf2(1, 0xff, bytes(8)))
        self.assertEqual((info.instance_id, info.autype, info.autype.name), (1, 255, 'Unassigned'))


class TestReaders(RoundTrip):

    def test_authentication_and_digest(self) -> None:
        from pcapkit.protocols.application.ospfv2.data import CryptographicAuthentication as Data_Auth
        from pcapkit.protocols.application.ospfv2.data import ExtendedCryptographicAuthentication as Data_Ext

        for autype, data, trailer, model in ((2, AUTH2, DIGEST, Data_Auth), (3, AUTH3, SEQ + DIGEST, Data_Ext)):
            with self.subTest(autype=autype):
                octets = ospf2(5, autype, data, trailer)
                info, caught = parse(octets)
                self.assertIsInstance(info.auth, model)
                self.assertEqual(info.auth.key_id, 1)
                self.assertEqual(info.trailer, trailer)
                # NOTE: A digest placed is no trailer warning.
                self.assertEqual(caught, [])
                self.assertRoundTrips(info, octets)
        info, _ = parse(ospf2(5, 3, AUTH3, SEQ + DIGEST))
        self.assertEqual(info.auth.seq, int.from_bytes(SEQ, 'big'))

    def test_checksum(self) -> None:
        """Left unused under AuType 2, and verified under AuType 1, whatever the Instance ID."""
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        self.assertEqual(parse(ospf2(1, 2, AUTH2, DIGEST, b'\x12\x34'), verify=True)[0].checksum_status,
                         ChecksumStatus.NOT_COMPUTED)
        octets = ospf2(1, 1, b'secret!!')
        right = internet(octets[:16] + octets[24:]).to_bytes(2, 'big')
        self.assertEqual(parse(octets[:12] + right + octets[14:], verify=True)[0].checksum_status,
                         ChecksumStatus.VALID)
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', True):
            self.assertEqual(make(instance_id=1, auth_type=1, auth_data=b'secret!!')[12:14], right)
            self.assertEqual(make(instance_id=1, auth_type=2, auth_data=AUTH2, trailer=DIGEST)[12:14], b'\0\0')


class TestMake(unittest.TestCase):

    def test_instance_id(self) -> None:
        self.assertEqual(make()[14:16], b'\0\0')
        for instance in (0, 1, 255):
            with self.subTest(instance=instance):
                self.assertEqual(make(instance_id=instance, auth_type=1, auth_data=b'secret!!', checksum=b'\0\0'),
                                 ospf2(instance, 1, b'secret!!'))
        self.assertEqual(make(instance_id=3, auth_type=2, auth_data=AUTH2, trailer=DIGEST, checksum=b'\0\0'),
                         ospf2(3, 2, AUTH2, DIGEST))

    def test_refusals(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, message in (({'instance_id': 256}, 'OSPF: invalid instance ID: 256'),
                                ({'instance_id': -1}, 'OSPF: invalid instance ID: -1'),
                                ({'auth_type': 256}, 'OSPF: invalid authentication type: 256'),
                                ({'auth_type': 0x0102}, 'OSPF: invalid authentication type: 258')):
            with self.subTest(fields=fields), self.assertRaisesRegex(ProtocolError, f'^{message}'):
                make(**fields)


class TestMimic(RoundTrip):

    OCTETS = ospf2(1, 2, AUTH2, DIGEST)

    def test_wireshark_reads_the_instance_id_as_unset(self) -> None:
        from pcapkit.protocols.application.ospfv2.data import CryptographicAuthentication as Data_Auth

        with mimic('wireshark'):
            info, _ = parse(self.OCTETS)
            self.assertEqual((info.instance_id, info.autype), (1, 2))
            self.assertIsInstance(info.auth, Data_Auth)
            self.assertRoundTrips(info, self.OCTETS)
            self.assertEqual(make(instance_id=1, auth_type=2, auth_data=AUTH2, trailer=DIGEST, checksum=b'\0\0'),
                             self.OCTETS)

    def test_a_16_bit_autype(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for engine in ('dpkt', 'scapy'):
            with self.subTest(engine), mimic(engine):
                info, _ = parse(self.OCTETS)
                self.assertNotIn('instance_id', info)
                self.assertEqual((info.autype, info.autype.name, info.auth), (0x0102, 'Deprecated', AUTH2))
                self.assertRoundTrips(info, self.OCTETS)
                self.assertEqual(make(auth_type=0x0102, auth_data=AUTH2, trailer=DIGEST, checksum=b'\0\0'),
                                 self.OCTETS)
                self.assertEqual(make(instance_id=0, auth_type=1, auth_data=b'secret!!', checksum=b'\0\0'),
                                 ospf2(0, 1, b'secret!!'))
                with self.assertRaisesRegex(ProtocolError, '^OSPF: instance ID 1 needs the 8-bit AuType of RFC 6549'):
                    make(instance_id=1)

    def test_instance_id_zero_reads_alike(self) -> None:
        """A packet whose Instance ID is 0 has one AuType whichever width reads it."""
        for engine in (None, 'wireshark', 'dpkt', 'scapy'):
            for autype, data, trailer in ((0, bytes(8), b''), (1, b'secret!!', b''), (2, AUTH2, DIGEST),
                                          (3, AUTH3, SEQ + DIGEST)):
                with self.subTest(engine, autype=autype), mimic(engine):
                    octets = ospf2(0, autype, data, trailer)
                    info, _ = parse(octets)
                    self.assertEqual((info.autype, info.get('instance_id', 0)), (autype, 0))
                    self.assertRoundTrips(info, octets)


if __name__ == '__main__':
    unittest.main()
