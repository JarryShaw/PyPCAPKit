# -*- coding: utf-8 -*-
"""The FMIPv6 messages of ICMPv6 type 150, read and made. C.f. #3768.

RFC 4068 section 6 lays out Experimental Mobility subtypes 2 to 5 as FMIPv6 messages of ICMPv6,
as type 154 keeps them (#3751). This module checks each against its layout under each
``PCAPKIT_MIMIC`` value, an ICMPv4 message of those subtypes kept as its octets, a Reserved bit
set, and a message the data ends inside an option of, which a construction refuses. Where Scapy
is installed, it reads no type 150 message, on the release CI pins alone (#3404). Every octet
string is built here.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, collect_protocol_warnings, mimic, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mldv2_scapy_cut_ahead_3471_unit import CutTestCase

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-type field tests and a process variable's switch at each site,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Undecoded: a Link-layer Address option, the New Access Point's (RFC 4068 section 6.4.3).
LLA = bytes.fromhex('1301' '01' '0011223344')

#: A Source Link-layer Address option (RFC 4861 section 4.6.1) of a 6-octet address.
SLLA = bytes.fromhex('0101' 'aabbccddeeff')

#: Each message by subtype: its Code, the octet after its Subtype, and the body fields it reads
#: into (RFC 4068 sections 6.1.1 to 6.2.2); the HI sets its S and U flags.
MESSAGES = {
    2: (0, 0x00, {'s_flag': None, 'u_flag': None, 'reserved': 0}),
    3: (0, 0x00, {'s_flag': None, 'u_flag': None, 'reserved': 0}),
    4: (0, 0xC0, {'s_flag': True, 'u_flag': True, 'reserved': 0}),
    5: (128, 0x00, {'s_flag': None, 'u_flag': None, 'reserved': 0}),
}


def message(subtype: int, octet: 'int | None' = None, kind: int = 150) -> bytes:
    """The message of ``subtype``, its checksum ``abcd``, the octet after its Subtype ``octet``."""
    code, given, _ = MESSAGES[subtype]
    return bytes([kind, code, 0xAB, 0xCD, subtype, given if octet is None else octet]) + b'\x12\x34' + LLA


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own, as ICMPv4 or ICMPv6 by its type."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return (ICMPv4 if packet[0] == 41 else ICMPv6)(io.BytesIO(packet), len(packet))


class LayoutTests(unittest.TestCase):
    """Each message reads into its RFC's fields, and builds from them byte-exactly."""

    def test_each_reads_as_rfc_4068_lays_it_out(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import FMIPv6Message
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for subtype, (_, _, fields) in MESSAGES.items():
            whole = message(subtype)
            for value in VALUES:
                with self.subTest(subtype=subtype, mimic=value), mimic(value), reported() as messages:
                    info = parse(whole).info
                    body = info.body
                    self.assertIsInstance(body, FMIPv6Message)
                    self.assertEqual(({key: body[key] for key in fields}, body.id, info.data),
                                     (fields, 0x1234, b''))
                    self.assertEqual([int(code) for code in body.options], [19])
                    again = ICMPv6.from_data(info)
                    self.assertEqual((bytes(again).hex(), again.info), (whole.hex(), info))
                self.assertEqual(messages, [])

    def test_the_maker_takes_a_member_or_an_int(self) -> None:
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for subtype, (code, _, fields) in MESSAGES.items():
            body = {key: value for key, value in fields.items() if value is not None}
            body.update(id=0x1234, options=[LLA])
            for given in (subtype, MobilitySubtype(subtype)):
                with self.subTest(subtype=repr(given)), collect_protocol_warnings() as messages:
                    made = ICMPv6.from_fields(type=150, code=code, checksum=b'\xab\xcd',
                                              body={'subtype': given, 'body': body})
                    self.assertEqual(bytes(made).hex(), message(subtype).hex())
                self.assertEqual(messages, [])

    def test_a_flag_off_an_hi_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype in (2, 3, 5):
            for flag in ('s_flag', 'u_flag'):
                with self.subTest(subtype=subtype, flag=flag), self.assertRaisesRegex(
                        ProtocolError, re.escape(f'[TypeNo 150] subtype {subtype} lays out no S or U flag')):
                    ICMPv6.from_fields(type=150, body={'subtype': subtype, 'body': {flag: False}})
        with self.assertRaisesRegex(ProtocolError, 'invalid reserved: 64'):
            ICMPv6.from_fields(type=150, body={'subtype': 4, 'body': {'reserved': 64}})


class ScopeTests(unittest.TestCase):
    """ICMPv4 carries no FMIPv6 message, so keeps one of those subtypes as its octets."""

    def test_icmpv4_keeps_its_octets(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype in MESSAGES:
            whole = message(subtype, kind=41)
            with self.subTest(subtype=subtype):
                with collect_protocol_warnings() as messages:
                    info = parse(whole).info
                self.assertEqual((info.body, info.data, messages), (None, whole[8:], []))
                with self.assertRaisesRegex(ProtocolError, re.escape(
                        f'[Subtype {subtype}] Experimental Mobility body not carried by this message type')):
                    ICMPv4.from_fields(type=41, body={'subtype': subtype, 'body': {'id': 1}})


def warned(bits: int) -> 'list[str]':
    """What a parse or a rebuild of a body of Reserved ``bits`` reports."""
    text = f'ICMPv6: [TypeNo 150] invalid FMIPv6Message reserved: reserved bits {bits:#x}, not 0'
    return [f'logged: {text}', f'warned: {text}']


class ReservedTests(unittest.TestCase):
    """A Reserved bit set is warned of, read and rebuilt as captured, and refused on construction,
    but under ``wireshark``, which reads it silently (#3808)."""

    def test_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype, octet, bits in ((2, 0x01, 0x01), (3, 0x80, 0x80), (4, 0xE1, 0x21), (5, 0xFF, 0xFF)):
            whole = message(subtype, octet)
            for value in VALUES:
                expected = [] if value == 'wireshark' else warned(bits)
                with self.subTest(subtype=subtype, mimic=value), mimic(value):
                    with reported() as messages:
                        info = parse(whole).info
                    self.assertEqual((info.body.reserved, messages), (bits, expected))
                    with reported() as messages:
                        self.assertEqual(bytes(ICMPv6.from_data(info)).hex(), whole.hex())
                    self.assertEqual(messages, expected)
                    body = {'reserved': bits, 'id': 0x1234, 'options': [LLA]}
                    if subtype == 4:
                        body.update(s_flag=True, u_flag=True)
                    fields = {'type': 150, 'code': whole[1], 'checksum': whole[2:4],
                              'body': {'subtype': subtype, 'body': body}}
                    if value != 'wireshark':
                        with self.assertRaisesRegex(ProtocolError, re.escape(warned(bits)[0][8:])):
                            ICMPv6.from_fields(**fields)
                        continue
                    self.assertEqual(bytes(ICMPv6.from_fields(**fields)).hex(), whole.hex())


class CutTests(CutTestCase):
    """A message the data ends inside an option of, on its own or behind IPv6 cutting it, reads as cut
    and keeps its body as its octets, as the rebuild reads it (#2880, #3880), and rebuilds as captured.
    Behind IPv6 declaring it ending there, the option runs past it, so the message is ``Raw``; a
    construction refuses it (#3958)."""

    def test_each_cut_inside_an_option(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for subtype, (code, octet, _) in MESSAGES.items():
            whole = bytes([150, code, 0xAB, 0xCD, subtype, octet]) + b'\x12\x34' + SLLA
            for cut, value in ((cut, value) for cut in (1, 2, 5) for value in VALUES):
                part = whole[:8 + cut]
                with self.subTest(subtype=subtype, cut=cut, mimic=value), mimic(value):
                    with reported() as messages:
                        alone = ICMPv6(io.BytesIO(part), len(part))
                    packet, framed = self.framed(part, len(whole))
                    self.assertEqual((messages, framed), ([], []))
                    self.assertEqual(alone.info.data.hex(), SLLA[:cut].hex())
                    for layer in (alone, packet.payload):
                        self.assertEqual((cut_at(layer.info), layer.info.body), (('data', 4 + cut), None))
                        self.rebuilds(layer, part)
                    self.frame_rebuilds(packet, part, len(whole))
                    packet, framed = self.framed(part, len(part))
                    self.assertEqual(framed, [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.assertEqual(bytes(packet.payload).hex(), part.hex())

    def test_a_construction_refuses_it(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype, (code, octet, _) in MESSAGES.items():
            for cut, value in ((cut, value) for cut in (1, 2, 5) for value in VALUES):
                text = f'ICMPv6: [TypeNo 150] invalid format: ND option running past the {cut} octet(s) of options'
                with self.subTest(subtype=subtype, cut=cut, mimic=value), mimic(value), self.assertRaisesRegex(
                        ProtocolError, f'^{re.escape(text)}$'):
                    ICMPv6.from_fields(type=150, code=code, body={
                        'subtype': subtype, 'reserved': bytes([octet, 0x12, 0x34]), 'data': SLLA[:cut]})


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads no type 150 message, as ``scapy`` has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_it_reads_no_type_150_message(self) -> None:
        from scapy.layers.inet6 import icmp6typescls, icmp6typesminhdrlen

        self.assertEqual((icmp6typesminhdrlen.get(150), 150 in icmp6typescls), (None, False))


if __name__ == '__main__':
    unittest.main()
