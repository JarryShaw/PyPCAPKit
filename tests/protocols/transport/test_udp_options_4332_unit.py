# -*- coding: utf-8 -*-
"""The UDP surplus area reads as RFC 9868 options (#4332).

The owner ruled on #4323 that the surplus area is placed by its specification, so
its trailer never warns. These tests pin the reading of it as UDP options: each
option at the fields RFC 9868 gives it, the octets after EOL as the trailer, the
area kept whole wherever the RFC has a receiver ignore every option, the
reports of what a sender must not write, and the round trip of each case. Every
case builds its own octets in memory and reads no capture.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked datagrams, one per rule of RFC 9868 the reader
#: follows, each parsed and rebuilt.
__tier__ = 'ALL'


def ocs(body: bytes, size: int) -> bytes:
    """The Option Checksum of ``body``, the area after it, in an area of ``size`` octets (RFC 9868 section 9)."""
    from pcapkit.corekit.checksum.internet import compute_checksum
    return compute_checksum(bytes(2) + body, prefix=size.to_bytes(2, 'big'), nonzero=True)


def datagram(payload: bytes, body: bytes, *, checksum: bytes = b'\x00\x00', pad: bytes | None = None,
             check: bytes | None = None) -> bytes:
    """A UDP datagram from port 1000 to 2000 whose surplus area holds ``body`` behind its OCS."""
    length = 8 + len(payload)
    pad = bytes(length % 2) if pad is None else pad
    check = ocs(body, len(pad) + 2 + len(body)) if check is None else check
    return b'\x03\xe8\x07\xd0' + length.to_bytes(2, 'big') + checksum + payload + pad + check + body


#: Surplus areas RFC 9868 has a receiver ignore every option of, so the area is
#: kept whole: (octets, what breaks).
UNREAD = {
    'alignment octet not zero': datagram(b'abc', b'\x04\x04\x05\x78', pad=b'\x01'),
    'OCS fails': datagram(b'ab', b'\x04\x04\x05\x78', check=b'\x12\x34'),
    'zero OCS, nonzero UDP checksum': datagram(b'ab', b'\x04\x04\x05\x78', check=b'\x00\x00', checksum=b'\x11\x11'),
    'Length below its kind': datagram(b'ab', b'\x04\x03\x05'),
    'Length overruns the area': datagram(b'ab', b'\x0a\x09\x05'),
    'Length octet missing': datagram(b'ab', b'\x0a'),
    'Extended Length below its header': datagram(b'ab', b'\x0a\xff\x00\x03'),
    'UNSAFE kind unregistered': datagram(b'ab', b'\xc8\x04\x05\x06'),
    'Frag. Start before its FRAG': datagram(b'ab', b'\x03\x0a' + bytes(8)),
    'FRAG twice': datagram(b'', (b'\x03\x0a\x00\x1e' + bytes(6)) * 2),
    'FRAG malformed': datagram(b'', b'\x03\x0b' + bytes(9)),
    'area shorter than the OCS': b'\x03\xe8\x07\xd0\x00\x0a\x00\x00ab\x01',
}



def fragment(data: bytes) -> bytes:
    """A conforming non-terminal fragment, its FRAG's Frag. Start at ``data`` (RFC 9868 section 11.4)."""
    return datagram(b'', b'\x03\x0a' + (8 + 2 + 10).to_bytes(2, 'big') + b'\x00\x00\x00\x07\x00\x00' + data)


#: Surplus areas read as options, each rebuilt byte for byte.
READ = {
    'odd Length, aligned OCS': datagram(b'abc', b'\x04\x04\x05\x78'),
    'zero OCS, zero UDP checksum': datagram(b'ab', b'\x04\x04\x05\x78', check=b'\x00\x00'),
    'every fixed length': datagram(b'ab', b'\x02\x06abcd\x04\x04\x05\x78\x05\x05\x0b\xb8\x03\x06\x06wxyz'
                                          b'\x07\x06wxyz\x08\x0a\x00\x00\x00\x05\x00\x00\x00\x06\x01\x00\x00'),
    'EXP': datagram(b'ab', b'\x7f\x06\x12\x34\xaa\xbb'),
    'EXP, extended': datagram(b'ab', b'\x7f\xff\x01\x04\x12\x34' + bytes(254)),
    'unknown SAFE kind': datagram(b'ab', b'\x0a\x04\x05\x06'),
    'malformed MDS': datagram(b'ab', b'\x04\x05\x05\x78\x00'),
    'no EOL': datagram(b'ab', b'\x01\x01'),
}


class TestUDPOptions(unittest.TestCase):
    """The surplus area, parsed, rebuilt and constructed, as RFC 9868 options."""

    @staticmethod
    def parse(octets: bytes) -> 'Any':
        """``octets`` parsed as UDP on its own, warnings collected as text."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            packet = UDP(octets, len(octets))
        packet.caught = [str(entry.message) for entry in caught]
        return packet

    @staticmethod
    def rebuild(packet: 'Any') -> bytes:
        """The octets ``packet``'s info rebuilds."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return UDP.from_data(packet.info).data

    def test_options_read_at_their_fields(self) -> None:
        """MDS and TIME are read at their fields (RFC 9868 sections 11.5 and 11.8), after EOL the trailer."""
        from pcapkit.const.udp.option import Option as K
        octets = datagram(b'ab', b'\x04\x04\x05\x78\x08\x0a\x00\x00\x00\x05\x00\x00\x00\x06\x01\x00\x00\x00')
        packet = self.parse(octets)
        info = packet.info
        self.assertEqual(packet.caught, [])
        self.assertEqual(info.ocs, octets[10:12])
        self.assertEqual(list(info.options.keys()), [K.Maximum_Datagram_Size, K.Timestamp, K.No_Operation,
                                                     K.End_of_Options_List])
        self.assertEqual((info.options[K.Maximum_Datagram_Size].length, info.options[K.Maximum_Datagram_Size].size),
                         (4, 1400))
        self.assertEqual((info.options[K.Timestamp].tsval, info.options[K.Timestamp].tsecr), (5, 6))
        self.assertEqual(info.trailer, b'\x00\x00')
        self.assertEqual(self.rebuild(packet), octets)

    def test_areas_read_as_options_round_trip(self) -> None:
        """Every area read as options holds them, warns of nothing, and rebuilds byte for byte."""
        for name, octets in READ.items():
            with self.subTest(name):
                packet = self.parse(octets)
                self.assertIn('options', packet.info)
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)

    def test_areas_left_unread_are_the_trailer(self) -> None:
        """An area RFC 9868 has every option ignored of is kept whole as the trailer, silently."""
        for name, octets in UNREAD.items():
            with self.subTest(name):
                packet = self.parse(octets)
                self.assertNotIn('options', packet.info)
                self.assertEqual(packet.info.trailer, octets[packet.info.len:])
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)

    def test_malformed_safe_option_reads_as_unassigned(self) -> None:
        """A SAFE option of a Length its kind is not given is malformed, and kept as its octets (section 10)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.data import MaximumDatagramSize, UnassignedOption
        option = self.parse(READ['malformed MDS']).info.options[K.Maximum_Datagram_Size]
        self.assertIsInstance(option, UnassignedOption)
        self.assertIsInstance(self.parse(READ['odd Length, aligned OCS']).info.options[K.Maximum_Datagram_Size],
                              MaximumDatagramSize)
        self.assertEqual((option.length, option.data), (5, b'\x05\x78\x00'))

    def test_extended_format(self) -> None:
        """An option past 254 octets is built in the extended format, and holds its Extended Length."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        packet = UDP.from_fields(options=[(K.RFC_3692_style_experiments, {'data': bytes(300)})])
        option = packet.info.options[K.RFC_3692_style_experiments]
        self.assertEqual((option.length, option.ext_length, option.exid, len(option.data)), (255, 306, 0, 300))
        self.assertEqual(self.rebuild(packet), packet.data)

    def test_sender_breaches_warn_and_are_refused(self) -> None:
        """What a sender must not write warns on a parse and a rebuild, and is refused on construction."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        cases = {
            'must-support after another SAFE option': (
                datagram(b'ab', b'\x08\x0a' + bytes(8) + b'\x04\x04\x05\x78'),
                {'options': [b'\x08\x0a' + bytes(8), (K.Maximum_Datagram_Size, {})]},
                'UDP: [Opt 4] must-support option follows 8, which it must precede'),
            'octets after EOL not zero': (
                datagram(b'ab', b'\x00\x01'),
                {'options': [(K.End_of_Options_List, {})], 'trailer': b'\x01'},
                "UDP: octets after EOL are not zero: b'\\x01'"),
            'extended format at 254 or less': (
                datagram(b'ab', b'\x7f\xff\x00\x08\x12\x34\xaa\xbb'),
                {'options': [b'\x7f\xff\x00\x06\x00\x00']},
                'UDP: [Opt 127] Extended Length 8 is below 255, which the default format carries'),
        }
        for name, (octets, fields, message) in cases.items():
            with self.subTest(name):
                packet = self.parse(octets)
                self.assertEqual(packet.caught, [message])
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    self.assertEqual(UDP.from_data(packet.info).data, octets)
                self.assertEqual([str(entry.message) for entry in caught], [message])
                with self.assertRaises(ProtocolError):
                    UDP.from_fields(payload=b'ab', **fields)

    def test_make_refuses_a_trailer_the_options_do_not_end_before(self) -> None:
        """With options, the trailer is the octets after their EOL, so it needs one, and one last."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        with self.assertRaisesRegex(ProtocolError, 'they end on none'):
            UDP.from_fields(options=[(K.No_Operation, {})], trailer=b'\x00')
        with self.assertRaisesRegex(ProtocolError, 'must be the last'):
            UDP.from_fields(options=[(K.End_of_Options_List, {}), (K.No_Operation, {})])

    def test_ocs_is_computed_or_zero(self) -> None:
        """The OCS is computed nonzero by default, zero where checksums are not computed, or as given."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities import config
        options = [(K.Maximum_Datagram_Size, {'size': 1400})]
        computed = UDP.from_fields(payload=b'ab', options=options)
        self.assertEqual(computed.data[10:12], ocs(b'\x04\x04\x05\x78', 6))
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            self.assertEqual(UDP.from_fields(payload=b'ab', options=options).data[10:12], b'\x00\x00')
        given = ocs(b'\x04\x04\x05\x78', 6)
        self.assertEqual(UDP.from_fields(payload=b'ab', options=options, ocs=given).data[10:12], given)

    def test_make_refuses_what_a_receiver_discards(self) -> None:
        """A built area a receiver discards would read back without its options, so it is refused."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        mds = [(K.Maximum_Datagram_Size, {'size': 1400})]
        cases = {
            'zero OCS, UDP checksum given': ({'options': mds, 'ocs': b'\x00\x00', 'checksum': b'\x11\x11'},
                                             'beside a UDP checksum, given,'),
            'zero OCS, UDP checksum left to the IP layer': ({'options': mds, 'ocs': b'\x00\x00'},
                                                            'computed or left to the IP layer'),
            'OCS fails': ({'options': mds, 'ocs': b'\x12\x34'}, 'fails over the options'),
            'FRAG beside user data': ({'options': [(K.Fragmentation, {'data': bytes(8)})]},
                                      'FRAG beside 2 octets of user data'),
            'UNSAFE kind unregistered': ({'options': [(200, {'data': b'ab'})]}, 'UNSAFE option is not supported'),
            'Length overruns the area': ({'options': [b'\x0a\x09\x05']}, 'overruns the area'),
            'Length past the payload': ({'options': mds, 'total_length': 12}, 'does not end at the payload'),
        }
        for name, (fields, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(ProtocolError, message):
                UDP.from_fields(payload=b'ab', **fields)

    def test_a_fragment_is_its_frags_data(self) -> None:
        """A FRAG's fragment data holds no options, so the FRAG holds it, read as no option (section 11.4, #4438)."""
        from pcapkit.const.udp.option import Option as K
        for data in (b'\x01\x04\x04\x05\xb4\x00', b'\x00data', b'\xc2\x02'):
            with self.subTest(data=data):
                octets = fragment(data)
                packet = self.parse(octets)
                self.assertEqual(list(packet.info.options.keys()), [K.Fragmentation])
                self.assertEqual(packet.info.options[K.Fragmentation].data, data)
                self.assertNotIn('trailer', packet.info)
                self.assertEqual(packet.caught, [])
                self.assertEqual(self.rebuild(packet), octets)

    def test_octets_after_eol_not_zero_discard_the_options(self) -> None:
        """A receiver finding octets after EOL not zero discards the options, kept whole (section 11.1)."""
        octets = datagram(b'ab', b'\x04\x04\x05\x78\x00\x00\x01')
        packet = self.parse(octets)
        self.assertNotIn('options', packet.info)
        self.assertEqual(packet.info.trailer, octets[10:])
        self.assertEqual(packet.caught, ["UDP: octets after EOL are not zero: b'\\x00\\x01'"])
        self.assertEqual(self.rebuild(packet), octets)

    def test_engines_leave_the_area_unread(self) -> None:
        """No engine reads the surplus area as options, so under each it is the trailer, whole."""
        octets = READ['every fixed length']
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                packet = self.parse(octets)
                self.assertNotIn('options', packet.info)
                self.assertEqual(packet.info.trailer, octets[10:])
                self.assertEqual(self.rebuild(packet), octets)

    def test_register_option(self) -> None:
        """A kind registered is stored and read, the same entry again is a no-op, and another one warns."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.foundation.registry.protocols.transport import register_udp_option
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import RegistryError
        from pcapkit.utilities.warnings import RegistryWarning
        code = K.RESERVED_for_Authentication
        try:
            with self.assertWarns(RegistryWarning):
                register_udp_option(code, 'unassigned')
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                register_udp_option(code, 'unassigned')
            with self.assertWarns(RegistryWarning):
                UDP.register_option(code, 'echo')
            self.assertEqual(UDP.__option__.get(code), 'echo')
            UDP.register_option(200, 'unassigned')
            self.assertIn(200, self.parse(datagram(b'', b'\x03\x0a\x00\x16' + bytes(6) + b'\xc8\x02')).info.options)
            with self.assertRaises(RegistryError):
                register_udp_option(code, 'no_such_option')
        finally:
            UDP.__option__[code] = 'auth'
            UDP.__option__.pop(200, None)
        self.assertIsNone(UDP.__option__.get(200))


if __name__ == '__main__':
    unittest.main()
