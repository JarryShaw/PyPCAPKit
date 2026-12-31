# -*- coding: utf-8 -*-
"""The SAFE UDP options read and built at the layouts RFC 9868 gives them (#4437).

#4332 read the surplus area as options and laid out EOL, NOP and MDS alone. These
tests pin the rest of the SAFE layouts of RFC 9868 section 11 but FRAG's: APC with
its CRC32c, MRDS, REQ and RES, TIME, AUTH and EXP with its ExID, which the UDP rows
of the TCP/UDP ExID registry resolve. They pin too that a receiver interprets the
first instance of a kind that does not repeat alone (section 10), and the warning
past seven consecutive NOPs (section 11.2). Every case builds its own octets in
memory and reads no capture.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked datagrams, one per layout and rule of RFC 9868
#: the reader follows, each parsed and rebuilt.
__tier__ = 'ALL'


def datagram(payload: bytes, body: bytes) -> bytes:
    """A UDP datagram from port 1000 to 2000, of no UDP checksum, whose surplus area holds ``body`` behind its OCS."""
    from pcapkit.corekit.checksum.internet import compute_checksum
    length = 8 + len(payload)
    pad = bytes(length % 2)
    size = (len(pad) + 2 + len(body)).to_bytes(2, 'big')
    ocs = compute_checksum(bytes(2) + body, prefix=size, nonzero=True)
    return b'\x03\xe8\x07\xd0' + length.to_bytes(2, 'big') + b'\x00\x00' + payload + pad + ocs + body


def parse(octets: bytes) -> 'Any':
    """``octets`` parsed as UDP on its own, warnings collected as text."""
    from pcapkit.protocols.transport.udp.protocol import UDP
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        packet = UDP(octets, len(octets))
    packet.caught = [str(entry.message) for entry in caught]
    return packet


def rebuild(packet: 'Any') -> bytes:
    """The octets ``packet``'s info rebuilds."""
    from pcapkit.protocols.transport.udp.protocol import UDP
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return UDP.from_data(packet.info).data


class TestUDPSafeLayouts(unittest.TestCase):
    """Each SAFE layout, parsed, rebuilt and constructed."""

    def test_each_layout_reads_at_its_fields(self) -> None:
        """Each option reads as its layout's data model, at its fields, silently, and rebuilds byte for byte."""
        from pcapkit.const.udp.exid import ExID
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp import data as D
        cases = {
            K.Additional_Payload_Checksum: (b'\x02\x06abcd', D.AdditionalPayloadChecksum, {'checksum': b'abcd'}),
            K.Maximum_Reassembled_Datagram_Size: (b'\x05\x05\x0b\x6e\x02', D.MaximumReassembledDatagramSize,
                                                  {'size': 2926, 'segs': 2}),
            K.Request: (b'\x06\x06abcd', D.Echo, {'token': b'abcd'}),
            K.Response: (b'\x07\x06wxyz', D.Echo, {'token': b'wxyz'}),
            K.Timestamp: (b'\x08\x0a\x00\x00\x00\x05\x00\x00\x00\x06', D.Timestamp, {'tsval': 5, 'tsecr': 6}),
            K.RESERVED_for_Authentication: (b'\x09\x05xyz', D.Authentication, {'data': b'xyz'}),
            K.RFC_3692_style_experiments: (b'\x7f\x06\x00\xd1\xaa\xbb', D.Experimental,
                                           {'exid': ExID.SIO_LOCAL_ID, 'data': b'\xaa\xbb'}),
        }
        for kind, (body, model, fields) in cases.items():
            with self.subTest(kind=kind.name):
                octets = datagram(b'ab', body)
                packet = parse(octets)
                option = packet.info.options[kind]
                self.assertIsInstance(option, model)
                self.assertEqual((option.kind, option.length), (kind, body[1]))
                self.assertEqual({key: option[key] for key in fields}, fields)
                self.assertEqual(packet.caught, [])
                self.assertEqual(rebuild(packet), octets)

    def test_make_builds_each_layout(self) -> None:
        """``make`` builds each layout from its keywords, and reads it back as built."""
        from pcapkit.const.udp.exid import ExID
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        cases = {
            K.Maximum_Reassembled_Datagram_Size: ({'size': 2886, 'segs': 3}, b'\x05\x05\x0b\x46\x03'),
            K.Request: ({'token': b'abcd'}, b'\x06\x06abcd'),
            K.Response: ({}, b'\x07\x06\x00\x00\x00\x00'),
            K.Timestamp: ({'tsval': 0x01020304, 'tsecr': 7}, b'\x08\x0a\x01\x02\x03\x04\x00\x00\x00\x07'),
            K.RESERVED_for_Authentication: ({'data': b'xyz'}, b'\x09\x05xyz'),
            K.RFC_3692_style_experiments: ({'exid': ExID.SIO_PEER_ID, 'data': b'q'}, b'\x7f\x05\x00\xd2q'),
        }
        for kind, (fields, body) in cases.items():
            with self.subTest(kind=kind.name):
                packet = UDP.from_fields(srcport=1000, dstport=2000, payload=b'ab', checksum=b'\x00\x00',
                                         options=[(kind, fields)])
                self.assertEqual(packet.data, datagram(b'ab', body))
                self.assertEqual(rebuild(packet), packet.data)

    def test_make_refuses_values_the_layout_cannot_hold(self) -> None:
        """A value too wide for its field, or octets not of the field's size, is refused."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError
        cases = {
            'APC checksum of 3 octets': (K.Additional_Payload_Checksum, {'checksum': b'abc'}),
            'MRDS segs past 8 bits': (K.Maximum_Reassembled_Datagram_Size, {'segs': 256}),
            'token of 5 octets': (K.Request, {'token': b'abcde'}),
            'TSval past 32 bits': (K.Timestamp, {'tsval': 1 << 32}),
            'ExID past 16 bits': (K.RFC_3692_style_experiments, {'exid': 0x10000}),
            'ExID a bool': (K.RFC_3692_style_experiments, {'exid': True}),
        }
        for name, (kind, fields) in cases.items():
            with self.subTest(name), self.assertRaises(ProtocolError):
                UDP.from_fields(payload=b'ab', options=[(kind, fields)])

    def test_apc_is_computed_over_the_user_data(self) -> None:
        """An APC given no checksum holds the CRC32c of the payload, in network byte order (section 11.3)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.corekit.checksum.crc import crc32c
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities import config
        options = [(K.Additional_Payload_Checksum, {})]
        packet = UDP.from_fields(payload=b'hello', options=options)
        self.assertEqual(packet.info.options[K.Additional_Payload_Checksum].checksum,
                         crc32c(b'hello').to_bytes(4, 'big'))
        self.assertEqual(crc32c(b'hello').to_bytes(4, 'big'), bytes.fromhex('9a71bb4c'))
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            packet = UDP.from_fields(payload=b'hello', checksum=b'\x00\x00', ocs=b'\x00\x00', options=options)
        self.assertEqual(packet.info.options[K.Additional_Payload_Checksum].checksum, bytes(4))
        given = UDP.from_fields(payload=b'hello', options=[(K.Additional_Payload_Checksum, {'checksum': b'abcd'})])
        self.assertEqual(given.info.options[K.Additional_Payload_Checksum].checksum, b'abcd')

    def test_apc_is_verified_under_checksum_verify(self) -> None:
        """Under ``CHECKSUM_VERIFY``, an APC records whether its CRC32c holds, and a wrong one warns but rebuilt."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config
        good = datagram(b'hello', b'\x02\x06\x9a\x71\xbb\x4c')
        bad = datagram(b'hello', b'\x02\x06abcd')
        self.assertNotIn('checksum_status', parse(good).info.options[K.Additional_Payload_Checksum])
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True):
            packet = parse(good)
            self.assertIs(packet.info.options[K.Additional_Payload_Checksum].checksum_status, ChecksumStatus.VALID)
            self.assertEqual(packet.caught, [])
            packet = parse(bad)
            self.assertIs(packet.info.options[K.Additional_Payload_Checksum].checksum_status, ChecksumStatus.INVALID)
            self.assertEqual(packet.caught, ['UDP: [Opt 2] APC 61626364 is wrong; 9a71bb4c expected'])
            self.assertEqual(rebuild(packet), bad)

    def test_a_longer_apc_fails_under_checksum_verify(self) -> None:
        """An APC longer than its layout reads as unassigned, yet fails under ``CHECKSUM_VERIFY`` (section 11.3)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.protocols.transport.udp import data as D
        from pcapkit.utilities import config
        extended = 'UDP: [Opt 2] Extended Length 8 is below 255, which the default format carries'
        for name, body, caught in (
                ('default', b'\x02\x07abcde',
                 ['UDP: [Opt 2] APC of 7 octets is malformed, so fails; 9a71bb4c expected']),
                ('extended', b'\x02\xff\x00\x08abcd',
                 ['UDP: [Opt 2] APC of 8 octets is malformed, so fails; 9a71bb4c expected', extended]),
        ):
            with self.subTest(format=name):
                octets = datagram(b'hello', body)
                self.assertNotIn('checksum_status', parse(octets).info.options[K.Additional_Payload_Checksum])
                with mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                    packet = parse(octets)
                option = packet.info.options[K.Additional_Payload_Checksum]
                self.assertIsInstance(option, D.UnassignedOption)
                self.assertIs(option.checksum_status, ChecksumStatus.INVALID)
                self.assertEqual(packet.caught, caught)
                self.assertEqual(rebuild(packet), octets)
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True):
            # NOTE: A repeat is not interpreted, so a longer APC after a good one does not fail.
            packet = parse(datagram(b'hello', b'\x02\x06\x9a\x71\xbb\x4c\x02\x07abcde'))
            first, second = packet.info.options.getlist(K.Additional_Payload_Checksum)
            self.assertIs(first.checksum_status, ChecksumStatus.VALID)
            self.assertNotIn('checksum_status', second)
            # NOTE: One too short for the layout has a receiver discard the options (section 10).
            octets = datagram(b'hello', b'\x02\x05abc')
            packet = parse(octets)
        self.assertIsNone(packet.info.get('options'))
        self.assertEqual((packet.caught, rebuild(packet)), ([], octets))

    def test_a_payload_being_rebuilt_does_not_warn_of_a_failing_apc(self) -> None:
        """While a payload is rebuilt, a failing APC still records ``checksum_status``, but warns no more."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config
        from pcapkit.utilities.contextvars import rebuilding
        # NOTE: A rebuilt payload's parse drops its warnings already (#2711), so the check is
        # called directly, as the checksum helpers of pcapkit.corekit.checksum are tested.
        for name, body, checksum in (('wrong', b'\x02\x06abcd', b'abcd'), ('longer', b'\x02\x07abcde', None)):
            with self.subTest(apc=name), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                packet = parse(datagram(b'hello', body))
                option = packet.info.options[K.Additional_Payload_Checksum]
                self.assertEqual(len(packet.caught), 1)
                for rebuilt, count in ((False, 1), (True, 0)):
                    token = rebuilding.set(rebuilt)
                    try:
                        with warnings.catch_warnings(record=True) as caught:
                            warnings.simplefilter('always')
                            packet._verify_apc(option, checksum)  # pylint: disable=protected-access
                    finally:
                        rebuilding.reset(token)
                    self.assertEqual((len(caught), option.checksum_status), (count, ChecksumStatus.INVALID))

    def test_unknown_exid_is_kept_as_its_code(self) -> None:
        """An ExID the registry records for no UDP experiment reads as its code, and rebuilds."""
        from pcapkit.const.udp.exid import ExID
        from pcapkit.const.udp.option import Option as K
        octets = datagram(b'ab', b'\x7f\x04\x12\x34')
        packet = parse(octets)
        exid = packet.info.options[K.RFC_3692_style_experiments].exid
        self.assertNotIsInstance(exid, ExID)
        self.assertEqual((exid, packet.info.options[K.RFC_3692_style_experiments].data), (0x1234, b''))
        self.assertEqual(rebuild(packet), octets)

    def test_extended_auth_and_exp(self) -> None:
        """AUTH and EXP read and rebuild in the extended format, holding its Extended Length."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp import data as D
        for kind, model, body, data in (
                (K.RESERVED_for_Authentication, D.Authentication, b'\x09\xff\x01\x04' + bytes(256), bytes(256)),
                (K.RFC_3692_style_experiments, D.Experimental, b'\x7f\xff\x01\x04\x00\xd2' + bytes(254), bytes(254)),
        ):
            with self.subTest(kind=kind.name):
                octets = datagram(b'ab', body)
                packet = parse(octets)
                option = packet.info.options[kind]
                self.assertIsInstance(option, model)
                self.assertEqual((option.length, option.ext_length, option.data), (255, 260, data))
                self.assertEqual(rebuild(packet), octets)

    def test_a_short_extended_auth_or_exp_rebuilds_extended(self) -> None:
        """An AUTH or EXP in the extended format at 254 octets or fewer warns, and rebuilds in that format."""
        from pcapkit.const.udp.option import Option as K
        for kind, body in (
                (K.RESERVED_for_Authentication, b'\x09\xff\x00\x06ab'),
                (K.RFC_3692_style_experiments, b'\x7f\xff\x00\x08\x00\xd1ab'),
        ):
            with self.subTest(kind=kind.name):
                octets = datagram(b'ab', body)
                packet = parse(octets)
                option = packet.info.options[kind]
                self.assertEqual((option.length, option.ext_length, option.data), (255, len(body), b'ab'))
                self.assertEqual(packet.caught, [f'UDP: [Opt {kind.value}] Extended Length {len(body)} is below 255, '
                                                 'which the default format carries'])
                self.assertEqual(rebuild(packet), octets)

    def test_a_repeated_kind_is_interpreted_once(self) -> None:
        """Of a kind but FRAG, NOP, EXP and UEXP, a later instance reads as unassigned and warns (section 10)."""
        from pcapkit.const.udp.option import Option as K
        from pcapkit.protocols.transport.udp import data as D
        from pcapkit.protocols.transport.udp.protocol import UDP
        octets = datagram(b'ab', b'\x08\x0a' + bytes(8) + b'\x08\x0a' + bytes(7) + b'\x01')
        packet = parse(octets)
        first, second = packet.info.options.getlist(K.Timestamp)
        self.assertIsInstance(first, D.Timestamp)
        self.assertIsInstance(second, D.UnassignedOption)
        self.assertEqual(second.data, bytes(7) + b'\x01')
        message = 'UDP: [Opt 8] kind repeats, so a receiver interprets its first instance alone'
        self.assertEqual(packet.caught, [message])
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            self.assertEqual(UDP.from_data(packet.info).data, octets)
            built = UDP.from_fields(srcport=1000, dstport=2000, payload=b'ab', checksum=b'\x00\x00',
                                    options=[(K.Timestamp, {}), (K.Timestamp, {})])
        self.assertEqual([str(entry.message) for entry in caught], [message, message])
        self.assertEqual(built.data, datagram(b'ab', (b'\x08\x0a' + bytes(8)) * 2))

    def test_exp_repeats_by_exid(self) -> None:
        """EXP may repeat, though not with the same ExID, which warns; NOP and other ExIDs are silent."""
        same = parse(datagram(b'ab', b'\x7f\x04\x00\xd1\x01\x7f\x05\x00\xd1z'))
        self.assertEqual(same.caught, ['UDP: [Opt 127] ExID 0x00d1 repeats, so a receiver interprets '
                                       'its first instance alone'])
        self.assertEqual(parse(datagram(b'ab', b'\x7f\x04\x00\xd1\x01\x01\x7f\x04\x00\xd2')).caught, [])

    def test_more_than_seven_nops_warn_once_per_run(self) -> None:
        """Seven consecutive NOPs read silently; each longer run warns once (section 11.2)."""
        from pcapkit.protocols.transport.udp.protocol import UDP
        message = 'UDP: more than 7 consecutive NOPs, which a sender aligns with at most'
        mds = b'\x04\x04\x05\x78'
        self.assertEqual(parse(datagram(b'ab', b'\x01' * 7 + mds)).caught, [])
        self.assertEqual(parse(datagram(b'ab', b'\x01' * 9 + mds)).caught, [message])
        octets = datagram(b'ab', b'\x01' * 8 + mds + b'\x01' * 8 + b'\x00')
        packet = parse(octets)
        self.assertEqual(packet.caught, [message, message])
        self.assertEqual(rebuild(packet), octets)
        with self.assertWarnsRegex(Warning, 'more than 7 consecutive NOPs'):
            UDP.from_fields(payload=b'ab', options=[b'\x01'] * 8)

    def test_engines_leave_the_layouts_unread(self) -> None:
        """No engine reads UDP options, so each layout's area is the trailer, whole, under every engine."""
        octets = datagram(b'ab', b'\x02\x06abcd\x05\x05\x0b\x6e\x02\x06\x06abcd\x08\x0a' + bytes(8)
                          + b'\x09\x03x\x7f\x04\x00\xd1')
        self.assertIn('options', parse(octets).info)
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                packet = parse(octets)
                self.assertNotIn('options', packet.info)
                self.assertEqual(packet.info.trailer, octets[10:])
                self.assertEqual(rebuild(packet), octets)


class TestUDPExIDRegistry(unittest.TestCase):
    """The UDP ExIDs, generated from IANA's TCP/UDP ExID registry (RFC 9868 section 26)."""

    def test_members_and_range(self) -> None:
        """The registry holds the UDP rows, takes 16-bit codes, and raises past them."""
        from pcapkit.const.udp.exid import ExID
        self.assertEqual({member.name: member.value for member in ExID},
                         {'SIO_LOCAL_ID': 0x00D1, 'SIO_PEER_ID': 0x00D2})
        for value in (-1, 0x10000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ExID(value)
        from pcapkit.const import UDP_ExID
        self.assertIs(UDP_ExID, ExID)

    def test_crawler_keeps_the_udp_rows(self) -> None:
        """The crawler keeps the rows naming UDP, and moves a description's trailing RFC to its references."""
        from pcapkit.vendor.udp.exid import ExID
        data = [
            'Value,Protocol,Description,Reference',
            '0x00D1,TCP,SIO LOCAL-ID,[draft-cmcc-tcp-sro-03]',
            '0x00D1,UDP,"SIO LOCAL-ID, per [RFC 9868]",[draft-cmcc-tcp-sro-03]',
            '0x454E,TCP,TCP-ENO [2],[RFC 8547]',
            '0x5555,"TCP, UDP",Both [3],[RFC 9999]',
        ]
        self.assertEqual(ExID.rows(data), [('0x00D1', 'SIO LOCAL-ID', '[draft-cmcc-tcp-sro-03][RFC 9868]'),
                                           ('0x5555', 'Both', '[RFC 9999]')])


if __name__ == '__main__':
    unittest.main()
