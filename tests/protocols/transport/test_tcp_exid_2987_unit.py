# -*- coding: utf-8 -*-
"""TCP splits the ExID off its experimental options, kinds 253 and 254 (GitHub issue #2987).

Each was read as octets. RFC 6994 section 3 puts a 16- or 32-bit ExID first in the
option, the experiment's data after it: the first two octets, or the first four where
they hold a 32-bit ExID IANA records. RFC 6994 sets no Length, so the option reads
silently, unless ``PCAPKIT_MIMIC`` is ``wireshark``, where the ExID is 16 bits and the
Lengths ``dissect_tcpopt_exp`` flags warn and build. Every case builds its own octets,
so this belongs to the unit tier.

"""
from __future__ import annotations

import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: TCP flags.
SYN, ACK = 0x02, 0x10
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')
#: Header fields of a construction other than its flags and options, as ``segment`` has them.
FIELDS = {'srcport': 40000, 'dstport': 9, 'seq_no': 1, 'ack_no': 2, 'window': 0xffff, 'checksum': b'\x00\x00'}


def segment(option: bytes, flags: int = SYN) -> bytes:
    """A TCP header carrying ``option``, padded with End of Option List."""
    option += bytes(-len(option) % 4)
    return (struct.pack('!HHII', 40000, 9, 1, 2) + bytes([(5 + len(option) // 4) << 4, flags])
            + b'\xff\xff\x00\x00\x00\x00' + option)


def made(option: bytes) -> bytes:
    """A SYN segment carrying ``option``, aligned as a construction aligns it: NOPs, then End of Option List."""
    pad = -len(option) % 4
    return segment(option + b'\x01' * (pad - 1) + b'\x00' if pad else option)


def read(raw: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse ``raw``: its first option and the warnings, then its rebuild's octets and warnings."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    with collect_protocol_warnings() as parsed:
        info = TCP(raw, len(raw)).info
    with collect_protocol_warnings() as rebuilt:
        octets = TCP.from_data(info).data
    return next(iter(info.options.values())), parsed, octets, rebuilt


def build(kind: int = 254, **fields: 'Any') -> bytes:
    """Construct a SYN segment carrying an experimental option of ``kind`` from ``fields``."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    return TCP.from_fields(options=[(kind, fields)], syn=True, **FIELDS).data


#: Experimental options, by name: the option, then the ExID and data read from it.
READS = {
    'a 16-bit ExID IANA records': ('fd06454e0102', 0x454E, '0102'),
    # IANA lists no unassigned band, so an ExID it records none of is kept as its code, not refused.
    'a 16-bit ExID IANA records none of': ('fe0612340102', 0x1234, '0102'),
    'a 32-bit ExID IANA records none of, read in 16 bits': ('fe0812345678abcd', 0x1234, '5678abcd'),
    'a 32-bit ExID IANA records': ('fe0875ecffee0102', 0x75ECFFEE, '0102'),
    'the other 32-bit ExID IANA records, alone': ('fd06e2d4c3d9', 0xE2D4C3D9, ''),
    "a 32-bit ExID's first half, under another magic number": ('fe0875ec12340102', 0x75EC, '12340102'),
    "a 32-bit ExID's first half, alone": ('fe0475ec', 0x75EC, ''),
    'a 16-bit ExID whose four octets read as a 16-bit one': ('fe06000000ac', 0x0000, '00ac'),
    'no ExID, at a Length of 3': ('fe03ab', None, 'ab'),
    'no ExID, at a Length of 2': ('fe02', None, ''),
}

#: Options ``dissect_tcpopt_exp`` flags, by name: the option and the warning under ``PCAPKIT_MIMIC`` wireshark.
FLAGGED = {
    'a Length of 2': ('fe02', 'invalid length: 2, below 4, which holds no ExID'),
    'a Length of 3': ('fd0301', 'invalid length: 3, below 4, which holds no ExID'),
    'TARR at a Length of 6': ('fe0600ac0102', 'invalid length: 6, not 4 or 5 for ExID 0x00ac'),
    'AccECN order 0 at a Length of 5': ('fe05acc001', 'invalid length: 5, not 4, 7, 10 or 13 for ExID 0xacc0'),
    'AccECN order 1 at a Length of 14': ('fe0eacc1' + '00' * 10,
                                         'invalid length: 14, not 4, 7, 10 or 13 for ExID 0xacc1'),
}

#: Options ``dissect_tcpopt_exp`` reads silently, though near those it flags.
UNFLAGGED = ('fe04454e', 'fe0400ac', 'fe0500ac01', 'fe04acc0', 'fe07acc1000001', 'fe0aacc0' + '00' * 6,
             'fe0dacc1' + '00' * 9, 'fe05acce01', 'fe0cf9890102030405060708')


class ExperimentalReadTests(unittest.TestCase):
    """The ExID is the first two octets, or four where IANA records them, and the data the rest."""

    def test_each_option_is_split(self) -> None:
        from pcapkit.const.tcp.exid import ExID
        from pcapkit.protocols.transport.tcp.data import Experimental

        for name, (option, exid, data) in READS.items():
            for kind in (253, 254):
                raw = segment(bytes([kind]) + bytes.fromhex(option)[1:])
                with self.subTest(name, kind=kind):
                    opt, parsed, octets, rebuilt = read(raw)
                    self.assertIsInstance(opt, Experimental)
                    self.assertEqual((opt.kind, opt.length, opt.exid, opt.data.hex()),
                                     (kind, len(option) // 2, exid, data))
                    # A member where IANA records the ExID, and the code where it records none.
                    recorded = exid in ExID._value2member_map_  # pylint: disable=protected-access
                    self.assertIs(type(opt.exid), type(None) if exid is None else ExID if recorded else int)
                    self.assertEqual((parsed, rebuilt, octets), ([], [], raw))

    def test_engines_read_it_as_the_default_does_and_silently(self) -> None:
        for engine in ('dpkt', 'scapy'):
            for name, (option, exid, data) in {**READS, **{name: (option, None, None)
                                                            for name, (option, _) in FLAGGED.items()}}.items():
                raw = segment(bytes.fromhex(option))
                with self.subTest(name, engine=engine), mimic(engine):
                    opt, parsed, octets, rebuilt = read(raw)
                    if data is not None:
                        self.assertEqual((opt.exid, opt.data.hex()), (exid, data))
                    self.assertEqual((parsed, rebuilt, octets), ([], [], raw))


class ExperimentalWiresharkTests(unittest.TestCase):
    """Under ``PCAPKIT_MIMIC`` wireshark, the ExID is 16 bits, and the Lengths it flags warn and build."""

    def test_a_32_bit_exid_reads_as_16(self) -> None:
        for option, data in (('fe0875ecffee0102', 'ffee0102'), ('fd06e2d4c3d9', 'c3d9')):
            raw = segment(bytes.fromhex(option))
            with self.subTest(option), mimic('wireshark'):
                opt, parsed, octets, rebuilt = read(raw)
                self.assertEqual((opt.exid, type(opt.exid), opt.data.hex()), (int(option[4:8], 16), int, data))
                self.assertEqual((parsed, rebuilt, octets), ([], [], raw))

    def test_the_lengths_it_flags_warn_and_build(self) -> None:
        for name, (option, warning) in FLAGGED.items():
            raw = segment(bytes.fromhex(option))
            with self.subTest(name), mimic('wireshark'):
                opt, parsed, octets, rebuilt = read(raw)
                expected = [f'TCP: [OptNo {raw[20]}] {warning}']
                self.assertEqual((parsed, rebuilt, octets), (expected, expected, raw))
                with collect_protocol_warnings() as constructed:
                    octets = build(exid=opt.exid, data=opt.data)
                self.assertEqual((constructed, octets),
                                 ([f'TCP: [OptNo 254] {warning}'], made(b'\xfe' + bytes.fromhex(option)[1:])))

    def test_the_lengths_it_does_not_flag_are_silent(self) -> None:
        for option in UNFLAGGED:
            raw = segment(bytes.fromhex(option))
            with self.subTest(option), mimic('wireshark'):
                _, parsed, octets, rebuilt = read(raw)
                self.assertEqual((parsed, rebuilt, octets), ([], [], raw))

    def test_none_is_flagged_unset(self) -> None:
        for name, (option, _) in FLAGGED.items():
            raw = segment(bytes.fromhex(option))
            with self.subTest(name):
                _, parsed, octets, rebuilt = read(raw)
                self.assertEqual((parsed, rebuilt, octets), ([], [], raw))


class ExperimentalMakeTests(unittest.TestCase):
    """``exid`` takes a member or an int, written in 32 bits above 0xFFFF; what reads back otherwise is refused."""

    def test_each_option_is_built_as_read(self) -> None:
        for name, (option, exid, data) in READS.items():
            with self.subTest(name):
                self.assertEqual(build(int(option[:2], 16), exid=exid, data=bytes.fromhex(data)),
                                 made(bytes.fromhex(option)))

    def test_a_member_builds_as_its_code(self) -> None:
        from pcapkit.const.tcp.exid import ExID

        for member in (ExID.TCP_ENO, ExID.Timestamp_Interval):
            with self.subTest(member):
                self.assertEqual(build(exid=member, data=b'\x01'), build(exid=int(member), data=b'\x01'))

    def test_what_reads_back_otherwise_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'a 32-bit ExID IANA records none of': (
                {'exid': 0x12345678}, 'ExID: 0x12345678, of 32 bits but no ExID recorded, read back as 16'),
            'two octets of data with no ExID': (
                {'exid': None, 'data': b'\x01\x02'}, 'data: 2 octets with no ExID, read back as one'),
            "a 16-bit ExID and data making IANA's 32-bit one": (
                {'exid': 0x75EC, 'data': b'\xff\xee'},
                'data: ffee first, read back with the ExID as the 32-bit Timestamp_Interval'),
            'data not bytes': ({'exid': 0x454E, 'data': 'ab'}, "data: 'ab', not bytes"),
            'an ExID past 32 bits': ({'exid': 1 << 32}, 'ExID'),
            'an ExID by name': ({'exid': 'TCP_ENO'}, "ExID: 'TCP_ENO'"),
            'an ExID of True': ({'exid': True}, 'ExID: True'),
        }
        for name, (fields, error) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(ProtocolError, '^TCP: invalid \\[OptNo 254\\] '
                                                                          + error.replace('(', '\\(')
                                                                          .replace(')', '\\)')):
                build(**fields)

    def test_one_octet_of_data_with_no_exid_builds(self) -> None:
        self.assertEqual(build(data=b'\xab'), made(bytes.fromhex('fe03ab')))

    def test_wireshark_refuses_a_32_bit_exid_alone(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('wireshark'):
            with self.assertRaisesRegex(ProtocolError, 'ExID: 0x75ecffee, where Wireshark reads 16 bits'):
                build(exid=0x75ECFFEE)
            # Read in 16 bits, the halves of one read back as they were given.
            self.assertEqual(build(exid=0x75EC, data=b'\xff\xee'), made(bytes.fromhex('fe0675ecffee')))


class ExperimentalCutTests(unittest.TestCase):
    """Parsed on its own, a cut inside the ExID or the data reads only the octets captured."""

    def test_a_cut_reads_the_octets_captured(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # The option, the octets of it captured, and the ExID and data read from them, unless
        # ``PCAPKIT_MIMIC`` is wireshark, which reads a 16-bit ExID.
        cases = (
            ('fe0875ecffee0102', 3, None, '75'),
            ('fe0875ecffee0102', 5, 0x75EC, 'ff'),
            ('fe0875ecffee0102', 7, 0x75ECFFEE, '01'),
            ('fd0812340102030405', 5, 0x1234, '01'),
            ('fd0812340102030405', 2, None, ''),
            ('fd0812340102030405', 1, None, ''),
        )
        for option, cut, wide, tail in cases:
            raw = segment(bytes.fromhex(option))[:20 + cut]
            for engine in (None, *ENGINES):
                exid, data = (0x75EC, 'ffee01') if engine == 'wireshark' and wide == 0x75ECFFEE else (wide, tail)
                with self.subTest(option, cut=cut, engine=engine), mimic(engine):
                    with collect_protocol_warnings() as parsed:
                        info = TCP(raw, len(raw)).info
                    opt = next(iter(info.options.values()))
                    self.assertEqual((info.get('__short_read__'), opt.exid, opt.data.hex(), parsed),
                                     (('options', cut), exid, data, []))
                    with collect_protocol_warnings() as rebuilt:
                        octets = TCP.from_data(info).data
                    self.assertEqual((octets, rebuilt), (raw, []))


if __name__ == '__main__':
    unittest.main()
