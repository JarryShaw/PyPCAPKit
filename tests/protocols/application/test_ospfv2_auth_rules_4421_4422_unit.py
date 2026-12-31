# -*- coding: utf-8 -*-
"""GitHub issues #4421 and #4422: OSPFv2's AuType 2 and 3 value rules, and AuType 2 under Mimic Mode.

* :class:`TestReserved` -- reserved octets of AuType 2 and 3 that are not zero
  (RFC 2328 D.3, RFC 7474 section 3) warn on a parse, rebuild as read, and are
  refused on a fresh construction; each engine reads them silently (#4421).
* :class:`TestAuthDataLen` -- an AuType 3 Auth Data Len under the 8 octets of its
  sequence number warns and is refused, but where a capture cuts it (#4421).
* :class:`TestAuType2Mimic` -- AuType 2's Authentication and digest under each
  engine (#4422).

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
DIGEST = b'\xab' * 16
SEQ = (7 << 32 | 42).to_bytes(8, 'big')


def auth2(reserved: bytes = b'\0\0', length: int = 16) -> bytes:
    """The AuType 2 Authentication field (RFC 2328 D.3), Key ID 1 and sequence number 7."""
    return reserved + bytes([1, length]) + (7).to_bytes(4, 'big')


def auth3(length: int = 24, reserved: bytes = b'\0\0\0') -> bytes:
    """The AuType 3 Authentication field (RFC 7474 section 3), Key ID 1."""
    return reserved + bytes([length]) + (1).to_bytes(4, 'big')


def ospf2(autype: int, data: bytes, trailer: bytes = b'', body: bytes = HELLO) -> bytes:
    """An OSPFv2 Hello whose trailer follows its Packet Length."""
    return (bytes([2, 1]) + (24 + len(body)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 4 + b'\0\0'
            + autype.to_bytes(2, 'big') + data + body + trailer)


def parse(octets: bytes) -> 'tuple[object, list[str]]':
    """The packet ``octets`` parse as, and every warning the parse gives."""
    from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        packet = OSPFv2(octets)
    return packet, [str(w.message) for w in caught]


def make(**kwargs: object) -> bytes:
    from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

    return bytes(OSPFv2.from_fields(type=1, router_id='1.1.1.1', checksum=b'\0\0', payload=HELLO, **kwargs))


class RoundTrip(unittest.TestCase):

    def assertRoundTrips(self, packet: object, octets: bytes) -> None:
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        info = packet.info  # type: ignore[attr-defined]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            for given in (info, info.to_dict()):
                self.assertEqual(bytes(OSPFv2.from_data(given)), octets)


#: Each AuType's packet with its reserved octets set, and the bits the report names.
RESERVED = (
    ('AuType 2', ospf2(2, auth2(b'\xbe\xef'), DIGEST), 0xbeef),
    ('AuType 3', ospf2(3, auth3(reserved=b'\0\1\0'), SEQ + DIGEST), 0x100),
)


class TestReserved(RoundTrip):

    def test_parse_warns_and_rebuilds(self) -> None:
        for name, octets, bits in RESERVED:
            with self.subTest(name):
                packet, caught = parse(octets)
                self.assertEqual(caught, [f'OSPFv2: invalid reserved: reserved bits {bits:#x}, not 0'])
                self.assertEqual(packet.info.auth.reserved, octets[16:16 + len(packet.info.auth.reserved)])
                self.assertRoundTrips(packet, octets)
        for name, octets in (('AuType 2', ospf2(2, auth2(), DIGEST)), ('AuType 3', ospf2(3, auth3(), SEQ + DIGEST))):
            with self.subTest(name, reserved='zero'):
                self.assertEqual(parse(octets)[1], [])

    def test_construction_refuses(self) -> None:
        from pcapkit.protocols.application.ospfv2.data import CryptographicAuthentication as Data_Auth
        from pcapkit.protocols.application.ospfv2.schema import CryptographicAuthentication as Schema_Auth
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'key_id': 1, 'len': 16, 'seq': 7}
        for name, auth_type, auth_data, trailer in (
            ('AuType 2 octets', 2, auth2(b'\xbe\xef'), DIGEST),
            ('AuType 2 dict', 2, {**fields, 'reserved': b'\xbe\xef'}, DIGEST),
            ('AuType 2 schema', 2, Schema_Auth(reserved=b'\xbe\xef', **fields), DIGEST),
            ('AuType 2 data model', 2, Data_Auth(reserved=b'\xbe\xef', **fields), DIGEST),
            ('AuType 3 octets', 3, auth3(reserved=b'\0\1\0'), SEQ + DIGEST),
            ('AuType 3 dict', 3, {'reserved': b'\0\1\0', 'len': 24, 'key_id': 1}, SEQ + DIGEST),
        ):
            with self.subTest(name), self.assertRaisesRegex(ProtocolError, 'invalid reserved: reserved bits'):
                make(auth_type=auth_type, auth_data=auth_data, trailer=trailer)

    def test_engines_read_them_silently(self) -> None:
        for engine in ENGINES:
            for name, octets, _ in RESERVED:
                with self.subTest(engine, packet=name), mimic(engine):
                    packet, caught = parse(octets)
                    self.assertEqual([m for m in caught if 'reserved' in m], [])
                    self.assertRoundTrips(packet, octets)
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        self.assertEqual(make(auth_type=octets[15], auth_data=octets[16:24], trailer=octets[44:]),
                                         octets)


class TestAuthDataLen(RoundTrip):

    MESSAGE = 'OSPFv2: invalid authentication data length: {}, under the 8 octets of its sequence number'

    def test_parse_warns_and_rebuilds(self) -> None:
        for length, warned in ((0, True), (4, True), (7, True), (8, False), (24, False)):
            with self.subTest(length=length):
                octets = ospf2(3, auth3(length), (SEQ + DIGEST)[:length])
                packet, caught = parse(octets)
                self.assertEqual(self.MESSAGE.format(length) in caught, warned)
                self.assertRoundTrips(packet, octets)

    def test_a_cut_length_is_quiet(self) -> None:
        for cut in (16, 18, 19):
            with self.subTest(cut=cut):
                caught = parse(ospf2(3, auth3(4))[:cut])[1]
                self.assertEqual([m for m in caught if 'authentication data length' in m], [])

    def test_construction_refuses(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, auth_data in (('octets', auth3(4)), ('dict', {'len': 4, 'key_id': 1})):
            with self.subTest(name), self.assertRaisesRegex(ProtocolError, self.MESSAGE.format(4)):
                make(auth_type=3, auth_data=auth_data, trailer=SEQ[:4])

    def test_engines_read_it_as_octets(self) -> None:
        octets = ospf2(3, auth3(4), SEQ[:4])
        for engine in ENGINES:
            with self.subTest(engine), mimic(engine):
                packet, caught = parse(octets)
                self.assertEqual(packet.info.auth, auth3(4))
                self.assertEqual([m for m in caught if 'authentication data length' in m], [])


class TestAuType2Mimic(RoundTrip):

    def outcome(self, octets: bytes) -> 'tuple[object, list[str]]':
        """The packet ``octets`` parse as, and the trailer warnings the parse gives."""
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
        from pcapkit.utilities.warnings import TrailerWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            packet = OSPFv2(octets)
        return packet, [str(w.message) for w in caught if issubclass(w.category, TrailerWarning)]

    def check(self, engine: 'str | None', *, schema: bool, digest: bool) -> None:
        from pcapkit.corekit.fields.misc import SchemaField
        from pcapkit.protocols.application.ospfv2.data import CryptographicAuthentication
        from pcapkit.protocols.application.ospfv2.schema import ospf_auth_data_selector
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic(engine):
            self.assertEqual(isinstance(ospf_auth_data_selector({'auth_type': 2}), SchemaField), schema)
            # NOTE: Where no digest is placed, the LLS block reads its octets, as Scapy's
            # OSPF_Hello reads LLS right after the body, and claims the rest.
            for name, octets, kept in (
                ('digest', ospf2(2, auth2(), DIGEST), 16),
                ('digest and LLS', ospf2(2, auth2(), DIGEST + LLS, HELLO_L), None),
            ):
                with self.subTest(engine, packet=name):
                    packet, trailers = self.outcome(octets)
                    if schema:
                        self.assertIsInstance(packet.info.auth, CryptographicAuthentication)
                        self.assertEqual(packet.info.auth.len, 16)
                    else:
                        self.assertEqual(packet.info.auth, auth2())
                    self.assertEqual(packet.info.trailer, octets[44:])
                    if digest or kept is None:
                        self.assertEqual(trailers, [])
                    else:
                        self.assertEqual(len(trailers), 1)
                        self.assertIn(f'OSPFv2: {kept} octets past the Packet Length', trailers[0])
                    self.assertRoundTrips(packet, octets)
            with self.subTest(engine, form='dict'), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                fields = {'key_id': 1, 'len': 16, 'seq': 7}
                if schema:
                    self.assertEqual(make(auth_type=2, auth_data=fields, trailer=DIGEST), ospf2(2, auth2(), DIGEST))
                else:
                    with self.assertRaisesRegex(ProtocolError, 'invalid type'):
                        make(auth_type=2, auth_data=fields, trailer=DIGEST)
                self.assertEqual(make(auth_type=2, auth_data=auth2(), trailer=DIGEST), ospf2(2, auth2(), DIGEST))

    def test_unset(self) -> None:
        self.check(None, schema=True, digest=True)

    def test_wireshark(self) -> None:
        # NOTE: As unset; dissect_ospf's 8-bit AuType after an RFC 6549 Instance ID is left out (#4422).
        self.check('wireshark', schema=True, digest=True)

    def test_dpkt(self) -> None:
        self.check('dpkt', schema=False, digest=False)

    def test_scapy(self) -> None:
        self.check('scapy', schema=True, digest=False)


if __name__ == '__main__':
    unittest.main()
