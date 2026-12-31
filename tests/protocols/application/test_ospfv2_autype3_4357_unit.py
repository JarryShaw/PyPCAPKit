# -*- coding: utf-8 -*-
"""GitHub issue #4357: OSPFv2's AuType 3 Authentication, read and built per RFC 7474.

RFC 7474 section 3 lays the 8-octet Authentication out as 24 zero bits, Auth Data
Len and a 32-bit Key ID, and section 2 puts the 64-bit sequence number in the 8
octets after the packet, which Auth Data Len counts with the digest after them.

* :class:`TestRead` -- the fields at their RFC offsets, the sequence number, the
  digest the ``DIGEST`` block places, and the trailer warning past it, each
  round-tripped.
* :class:`TestMake` -- each form ``make`` takes, and what it refuses.
* :class:`TestMimic` -- under each engine, the Authentication is 8 octets and no
  digest is placed, as at the base, and it round-trips.
* :class:`TestChecksum` -- the checksum is left unused, as AuType 2's (RFC 2328
  D.4.3), and as each engine verifies and computes it.

Every case builds its own octets.

"""

import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses and builds octets in memory, which do not differ by interpreter.
__tier__ = 'LATEST'

ENGINES = ('wireshark', 'dpkt', 'scapy')

#: A Hello body (RFC 2328 A.3.2), without and with the L-bit of its Options.
HELLO = b'\xff\xff\xff\0' + b'\0\x0a' + b'\x02' + b'\x01' + b'\0\0\0\x28' + b'\0' * 8
HELLO_L = HELLO[:6] + b'\x12' + HELLO[7:]
#: An LLS data block of one 32-bit word past its header (RFC 5613 section 2.2).
LLS = b'\0\0\0\2' + b'\0\1\0\0'

#: The sequence number: boot count 7, packet counter 42 (RFC 7474 section 2).
SEQ = (7 << 32 | 42).to_bytes(8, 'big')
DIGEST = b'\xab' * 16


def auth3(length: int, key_id: int = 0x01020304) -> bytes:
    """The AuType 3 Authentication field (RFC 7474 section 3)."""
    return b'\0\0\0' + bytes([length]) + key_id.to_bytes(4, 'big')


def ospf2(body: bytes, data: bytes, trailer: bytes = b'', autype: int = 3) -> bytes:
    """An OSPFv2 Hello whose trailer follows its Packet Length."""
    return (bytes([2, 1]) + (24 + len(body)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 4 + b'\0\0'
            + autype.to_bytes(2, 'big') + data + body + trailer)


def parse(octets: bytes) -> 'tuple[object, list[str]]':
    from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
    from pcapkit.utilities.warnings import TrailerWarning

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        packet = OSPFv2(octets)
    return packet, [str(w.message) for w in caught if issubclass(w.category, TrailerWarning)]


class RoundTrip(unittest.TestCase):

    def assertRoundTrips(self, packet: object, octets: bytes) -> None:
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        info = packet.info  # type: ignore[attr-defined]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            for given in (info, info.to_dict()):
                rebuilt = OSPFv2.from_data(given)
                self.assertEqual(bytes(rebuilt), octets)
                self.assertEqual(rebuilt.info, info)


class TestRead(RoundTrip):

    def test_fields_at_their_offsets(self) -> None:
        from pcapkit.const.ospf.authentication import Authentication
        from pcapkit.protocols.application.ospfv2.data import ExtendedCryptographicAuthentication

        octets = ospf2(HELLO, auth3(24), SEQ + DIGEST)
        packet, trailers = parse(octets)
        auth = packet.info.auth
        self.assertIs(packet.info.autype, Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers)
        self.assertIsInstance(auth, ExtendedCryptographicAuthentication)
        self.assertEqual((auth.reserved, auth.len, auth.key_id), (octets[16:19], octets[19], 0x01020304))
        self.assertEqual(auth.seq, int.from_bytes(octets[44:52], 'big'))
        self.assertEqual(divmod(auth.seq, 1 << 32), (7, 42))
        self.assertEqual(packet.info.trailer, SEQ + DIGEST)
        self.assertEqual(trailers, [])
        self.assertRoundTrips(packet, octets)

    def test_auth_data_len(self) -> None:
        """A short Auth Data Len warns of the octets past it and an over-long one is a cut, as for AuType 2."""
        for name, octets, count, seq in (
            ('short', ospf2(HELLO, auth3(20), SEQ + DIGEST), 4, True),
            ('over-long', ospf2(HELLO, auth3(40), SEQ + DIGEST), None, True),
            ('under the sequence number', ospf2(HELLO, auth3(4), SEQ + DIGEST), 20, False),
            ('cut in the sequence number', ospf2(HELLO, auth3(24), SEQ[:5]), None, False),
            ('no trailer', ospf2(HELLO, auth3(24)), None, False),
            ('digest and LLS', ospf2(HELLO_L, auth3(24), SEQ + DIGEST + LLS), None, True),
            ('digest, LLS and more', ospf2(HELLO_L, auth3(24), SEQ + DIGEST + LLS + b'zz'), 2, True),
        ):
            with self.subTest(name):
                packet, trailers = parse(octets)
                if count is None:
                    self.assertEqual(trailers, [])
                else:
                    self.assertEqual(len(trailers), 1)
                    self.assertIn(f'OSPFv2: {count} octets past the Packet Length', trailers[0])
                self.assertEqual('seq' in packet.info.auth, seq)
                self.assertRoundTrips(packet, octets)

    def test_selector(self) -> None:
        from pcapkit.const.ospf.authentication import Authentication
        from pcapkit.corekit.fields.misc import SchemaField
        from pcapkit.protocols.application.ospfv2.schema import (ExtendedCryptographicAuthentication,
                                                                 ospf_auth_data_selector)

        field = ospf_auth_data_selector({
            'auth_type': Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers,
        })
        self.assertIsInstance(field, SchemaField)
        self.assertIs(field.schema, ExtendedCryptographicAuthentication)


class TestMake(RoundTrip):

    def make(self, **kwargs: object) -> bytes:
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        return bytes(OSPFv2.from_fields(type=1, router_id='1.1.1.1', payload=HELLO, **kwargs))

    def test_forms(self) -> None:
        from pcapkit.const.ospf.authentication import Authentication
        from pcapkit.protocols.application.ospfv2.data import \
            ExtendedCryptographicAuthentication as Data_Extended
        from pcapkit.protocols.application.ospfv2.schema import \
            ExtendedCryptographicAuthentication as Schema_Extended

        expected = ospf2(HELLO, auth3(24), SEQ + DIGEST)
        fields = {'len': 24, 'key_id': 0x01020304}
        for auth_type in (Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers, 3):
            for name, auth_data in (
                ('octets', auth3(24)),
                ('schema', Schema_Extended(reserved=b'\0\0\0', **fields)),
                ('data model', Data_Extended(reserved=b'\0\0\0', **fields)),
                ('dict', fields),
                ('dict with seq', {**fields, 'seq': 7 << 32 | 42}),
            ):
                with self.subTest(auth_type=auth_type, form=name):
                    octets = self.make(checksum=b'\0\0', auth_type=auth_type, auth_data=auth_data,
                                       trailer=SEQ + DIGEST)
                    self.assertEqual(octets, expected)
                    self.assertRoundTrips(parse(octets)[0], octets)

    def test_refusals(self) -> None:
        from pcapkit.protocols.application.ospfv2.schema import CryptographicAuthentication
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'len': 24, 'key_id': 1}
        for name, auth_data, trailer, message in (
            ('short octets', b'\0' * 7, b'', 'must be 8 octets'),
            ('invalid type', 7, b'', 'invalid type'),
            ('AuType 2 schema', CryptographicAuthentication(reserved=b'\0\0', key_id=1, len=16, seq=0), b'',
             'invalid type'),
            ('missing key', {'len': 24}, b'', "missing 'key_id'"),
            ('two reserved octets', {**fields, 'reserved': b'\0\0'}, b'', 'reserved octets'),
            ('seq not in trailer', {**fields, 'seq': 1}, SEQ + DIGEST, 'is not the first 8 octets'),
            ('seq and no trailer', {**fields, 'seq': 1}, b'', 'is not the first 8 octets'),
            ('seq too wide', {**fields, 'seq': 1 << 64}, SEQ, 'sequence number'),
        ):
            with self.subTest(name), self.assertRaisesRegex(ProtocolError, message):
                self.make(auth_type=3, auth_data=auth_data, trailer=trailer)


class TestMimic(RoundTrip):

    def test_engines_read_octets(self) -> None:
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
        from pcapkit.protocols.application.ospfv2.schema import ospf_auth_data_selector
        from pcapkit.utilities.exceptions import ProtocolError

        octets = ospf2(HELLO, auth3(24), SEQ + DIGEST)
        for engine in ENGINES:
            with self.subTest(engine), mimic(engine):
                self.assertIsInstance(ospf_auth_data_selector({'auth_type': 3}), BytesField)
                packet, trailers = parse(octets)
                self.assertEqual(packet.info.auth, auth3(24))
                self.assertEqual(len(trailers), 1)
                self.assertIn('24 octets past the Packet Length', trailers[0])
                self.assertRoundTrips(packet, octets)
                with self.assertRaisesRegex(ProtocolError, 'invalid type'):
                    OSPFv2.from_fields(auth_type=3, auth_data={'len': 24, 'key_id': 1})


def internet(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(int.from_bytes(data[i:i + 2], 'big') for i in range(0, len(data), 2))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class TestChecksum(unittest.TestCase):

    #: Each cryptographic AuType's packet, its checksum zero.
    PACKETS = {2: ospf2(HELLO, b'\0\0\1\x10' + bytes(4), DIGEST, autype=2), 3: ospf2(HELLO, auth3(24), SEQ + DIGEST)}

    def outcome(self, autype: int, checksum: 'int | None') -> 'tuple[object, list[str]]':
        """The ``checksum_status`` and checksum warnings a parse gives, with the checksum right if :data:`None`."""
        from unittest import mock

        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        octets = self.PACKETS[autype]
        value = internet(octets[:16] + octets[24:24 + len(HELLO)]) if checksum is None else checksum
        octets = octets[:12] + value.to_bytes(2, 'big') + octets[14:]
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            status = OSPFv2(octets).info.get('checksum_status')
        return status, [str(w.message) for w in caught if issubclass(w.category, ChecksumWarning)]

    def built(self, autype: int) -> int:
        """The checksum a construction computes, where it is not given."""
        from unittest import mock

        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
        from pcapkit.utilities import config

        octets = self.PACKETS[autype]
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', True), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            built = bytes(OSPFv2.from_fields(type=1, router_id='1.1.1.1', payload=HELLO, auth_type=autype,
                                             auth_data=octets[16:24], trailer=octets[24 + len(HELLO):]))
        self.assertEqual(built[:12] + built[14:], octets[:12] + octets[14:])
        return int.from_bytes(built[12:14], 'big')

    def test_unset(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus

        for autype in (2, 3):
            with self.subTest(autype=autype):
                self.assertEqual(self.built(autype), 0)
                for checksum in (0, 0x1234):
                    self.assertEqual(self.outcome(autype, checksum), (ChecksumStatus.NOT_COMPUTED, []))

    def test_engines(self) -> None:
        """Wireshark verifies one not zero, Scapy computes AuType 3's, and DPKT is as unset."""
        from pcapkit.corekit.checksum.internet import ChecksumStatus

        right = internet(self.PACKETS[3][:16] + self.PACKETS[3][24:24 + len(HELLO)])
        for engine, verified, computed in (('wireshark', True, (0, 0)), ('dpkt', False, (0, 0)),
                                           ('scapy', False, (0, right))):
            for autype, value in zip((2, 3), computed):
                with self.subTest(engine, autype=autype), mimic(engine):
                    self.assertEqual(self.built(autype), value)
                    self.assertEqual(self.outcome(autype, 0), (ChecksumStatus.NOT_COMPUTED, []))
                    if verified:
                        self.assertEqual(self.outcome(autype, None), (ChecksumStatus.VALID, []))
                        status, caught = self.outcome(autype, 0x1234)
                        self.assertEqual((status, len(caught)), (ChecksumStatus.INVALID, 1))
                        self.assertIn('OSPFv2: checksum 0x1234 is wrong', caught[0])
                    else:
                        self.assertEqual(self.outcome(autype, 0x1234), (ChecksumStatus.NOT_COMPUTED, []))


if __name__ == '__main__':
    unittest.main()
