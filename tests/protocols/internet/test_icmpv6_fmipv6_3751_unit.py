# -*- coding: utf-8 -*-
"""The ICMPv6 FMIPv6 messages, type 154, read and made. C.f. #3751.

Type 154 is FMIPv6's (RFC 5568 sections 6.1.1 and 6.1.2), its Subtype numbered by IANA's FMIPv6
Message Types. #2560's generator pins one message; this module checks it against its layout, the HI
and HAck of RFC 5268 sections 6.2.1 and 6.2.2, which RFC 5568 section 1 bars a sender from, a
Subtype no specification lays out, kept as the DAR's Code Suffix 5 to 15 is (#3753), under each
``PCAPKIT_MIMIC`` value, and a message its frame declares, or a construction makes, short of its
fixed part, read as #3516 reads a Neighbor Discovery one. Where Scapy is installed, it reads no
FMIPv6 message, on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, collect_protocol_warnings, mimic, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import DeclaredShortTestCase

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-type field tests, a process variable's switch at each site, and a
#: sweep of every declared length, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Undecoded: a Link-layer Address option, the New Access Point's (RFC 5568 section 6.4.3).
LLA = bytes.fromhex('1301' '01' '0011223344')

#: A Router Solicitation for Proxy Advertisement, its checksum ``abcd`` (RFC 5568 section 6.1.1).
WHOLE = bytes.fromhex('9a00abcd' '02' '00' '1234') + LLA

#: The fields it reads into.
FIELDS = {'subtype': 2, 's_flag': None, 'u_flag': None, 'reserved': 0, 'id': 0x1234, 'data': b''}

#: An HI of Code 1 setting its S and U flags and Reserved 5, and an HAck of Code 128 (RFC 5268
#: sections 6.2.1 and 6.2.2), each with the fields it reads into.
HANDOVER = {
    4: (bytes.fromhex('9a01abcd' '04' 'c5' '1234') + LLA, {'s_flag': True, 'u_flag': True, 'reserved': 5}),
    5: (bytes.fromhex('9a80abcd' '05' '00' '1234') + LLA, {'s_flag': None, 'u_flag': None, 'reserved': 0}),
}

#: Subtypes no specification lays out an ICMPv6 message for: reserved and unassigned.
OTHERS = (0, 1, 6, 255)


def other(subtype: int) -> bytes:
    """A message of ``subtype``, laid out as :data:`WHOLE` is."""
    return WHOLE[:4] + bytes([subtype]) + WHOLE[5:]


def fixed(length: int) -> int:
    """The fixed part of :data:`WHOLE` cut at ``length``: the 8 its Subtype gives once held, else
    the 5 through it (RFC 5568 section 6.1.1)."""
    return 8 if length > 4 else 5


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


class LayoutTests(DeclaredShortTestCase):
    """The message reads into its RFC's fields, and builds from them byte-exactly."""

    def test_the_message_reads_as_its_rfc_lays_it_out(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                layer = parse(WHOLE)
                info = layer.info
                self.assertEqual((type(info).__name__, info.type, info.code), ('FMIPv6', 154, 0))
                self.assertEqual({key: info[key] for key in FIELDS}, FIELDS)
                self.assertEqual([int(code) for code in info.options], [19])
                self.rebuilds(layer, WHOLE)
            self.assertEqual(messages, [])

    def test_the_maker_builds_it(self) -> None:
        from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for type_, subtype in ((154, 2), (Type(154), FMIPv6MessageType.RtSolPr)):
            with self.subTest(type=type_), collect_protocol_warnings() as messages:
                made = ICMPv6.from_fields(type=type_, checksum=WHOLE[2:4],
                                          body={'subtype': subtype, 'id': 0x1234, 'options': [LLA]})
                self.assertEqual(bytes(made).hex(), WHOLE.hex())
                made = ICMPv6.from_fields(type=type_, checksum=WHOLE[2:4], body=WHOLE[4:])
                self.assertEqual(bytes(made).hex(), WHOLE.hex())
            self.assertEqual(messages, [])

    def test_a_proxy_router_advertisement(self) -> None:
        from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType

        # Code 5, a Proxy Router Advertisement's last (RFC 5568 section 6.1.2), is not checked
        whole = bytes.fromhex('9a05abcd' '03' '00' '1234') + LLA
        with collect_protocol_warnings() as messages:
            layer = parse(whole)
        self.assertEqual(messages, [])
        self.assertEqual((layer.info.code, layer.info.subtype, list(layer.info.options)),
                         (5, FMIPv6MessageType.PrRtAdv, [19]))
        self.rebuilds(layer, whole)


class SubtypeTests(DeclaredShortTestCase):
    """A Subtype RFC 5568 lays out no message for keeps its octets past it as ``data``."""

    def test_every_other_subtype_keeps_its_octets(self) -> None:
        # dissect_icmpv6 reads an Identifier and options whatever the Subtype, which no specification lays out here
        for subtype in OTHERS:
            whole = other(subtype)
            for value in VALUES:
                with self.subTest(subtype=subtype, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(whole)
                        info = layer.info
                        self.assertEqual((info.subtype, info.reserved, info.id, info.options, info.data),
                                         (subtype, None, None, None, whole[5:]))
                        self.rebuilds(layer, whole)
                    self.assertEqual(messages, [])

    def test_a_maker_refuses_a_field_its_subtype_lacks(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'subtype': 6, 'id': 1}, 'subtype 6 lays out no Reserved, Identifier or options'),
            ({'subtype': 0, 's_flag': True}, 'subtype 0 lays out no Reserved, Identifier or options'),
            ({'subtype': 2, 'data': b'ab'}, 'subtype 2 lays out no octets past its options'),
            ({'subtype': 3, 'u_flag': False}, 'subtype 3 lays out no S or U flag'),
        )
        for value in VALUES:
            for body, message in cases:
                with self.subTest(body=body, mimic=value), mimic(value):
                    with self.assertRaisesRegex(ProtocolError, re.escape(message)):
                        ICMPv6.from_fields(type=154, body=body)
            with self.subTest(mimic=value), mimic(value):
                made = ICMPv6.from_fields(type=154, checksum=b'\xab\xcd', body={'subtype': 6, 'data': b'\xc0\x00'})
                self.assertEqual(bytes(made).hex(), '9a00abcd06c000')


def deprecated(subtype: int) -> 'list[str]':
    """What a parse or a rebuild of an HI or HAck reports, as RFC 5568 section 1 deprecates them."""
    message = f'ICMPv6: [TypeNo 154] deprecated subtype: {subtype}'
    return [f'logged: {message}', f'warned: {message}']


class HandoverTests(DeclaredShortTestCase):
    """An HI or HAck reads as RFC 5268 lays it out, warned of but under ``wireshark``, which reads it
    silently, as does the rebuild, byte-exactly; a construction is refused but there."""

    def test_each_reads_and_rebuilds(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for subtype, (whole, fields) in HANDOVER.items():
            for value in VALUES:
                expected = [] if value == 'wireshark' else deprecated(subtype)
                with self.subTest(subtype=subtype, mimic=value), mimic(value):
                    with reported() as messages:
                        info = parse(whole).info
                    self.assertEqual(messages, expected)
                    self.assertEqual({key: info[key] for key in FIELDS},
                                     dict(FIELDS, subtype=subtype, **fields))
                    self.assertEqual([int(code) for code in info.options], [19])
                    with reported() as messages:
                        again = ICMPv6.from_data(info)
                        self.assertEqual((bytes(again).hex(), again.info), (whole.hex(), info))
                    self.assertEqual(messages, expected)

    def test_a_construction_is_refused_but_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype, (whole, fields) in HANDOVER.items():
            body = {key: value for key, value in fields.items() if value is not None}
            body.update(subtype=subtype, id=0x1234, options=[LLA])
            for value in VALUES:
                with self.subTest(subtype=subtype, mimic=value), mimic(value), reported() as messages:
                    if value != 'wireshark':
                        with self.assertRaisesRegex(ProtocolError, f'deprecated subtype: {subtype}'):
                            ICMPv6.from_fields(type=154, code=whole[1], body=body)
                        continue
                    made = ICMPv6.from_fields(type=154, code=whole[1], checksum=whole[2:4], body=body)
                    self.assertEqual(bytes(made).hex(), whole.hex())
                    self.assertEqual(messages, [])

    def test_an_hi_reserved_past_six_bits_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('wireshark'):
            made = ICMPv6.from_fields(type=154, body={'subtype': 4, 'reserved': 63})
            self.assertEqual(bytes(made)[4:8].hex(), '043f0000')
            with self.assertRaisesRegex(ProtocolError, 'reserved'):
                ICMPv6.from_fields(type=154, body={'subtype': 4, 'reserved': 64})

    def test_one_declared_short(self) -> None:
        # tshark marks each "Malformed Packet", as for a Router Solicitation for Proxy Advertisement
        whole = HANDOVER[4][0]
        for declared in range(5, fixed(len(whole))):
            for value in VALUES:
                expected = warning(declared) if value == 'wireshark' else deprecated(4)
                with self.subTest(declared=declared, mimic=value):
                    packet = self.declared(whole, declared, value, expected)
                    self.assertIsNotNone(packet.payload.info.get('__short_read__'))


def warning(length: int) -> 'list[str]':
    """What ``wireshark`` reports of a message its frame declares ``length`` octets."""
    message = f'ICMPv6: [TypeNo 154] ICMP length {length} is short of the {fixed(length)}-octet fixed part'
    return [f'logged: {message}', f'warned: {message}']


class DeclaredShortTests(DeclaredShortTestCase):
    """A message its frame declares short of its fixed part reads as #3516 reads an ND one."""

    def test_as_unset_and_under_dpkt_and_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # Scapy reads no FMIPv6 message, so ``scapy`` reads one so short as unset does
        for declared in range(1, fixed(len(WHOLE))):
            for value in (None, 'dpkt', 'scapy'):
                with self.subTest(declared=declared, mimic=value):
                    packet = self.declared(WHOLE, declared, value, [])
                    if declared < 4:
                        # short of the ICMPv6 header, as a capture cut there is behind IPv6
                        self.assertNotIsInstance(packet.payload, ICMPv6)
                        continue
                    self.reads_as_cut(packet, WHOLE[:declared], value)

    def test_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for declared in range(1, fixed(len(WHOLE))):
            with self.subTest(declared=declared):
                if declared < 4:
                    packet = self.declared(WHOLE, declared, 'wireshark', [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    continue
                packet = self.declared(WHOLE, declared, 'wireshark', warning(declared))
                self.reads_as_cut(packet, WHOLE[:declared], 'wireshark')

    def test_another_subtype_is_short_only_of_its_subtype(self) -> None:
        # tshark flags 5 to 7 octets too, as it reads an Identifier at octets 6 and 7 whatever the Subtype
        whole = other(6)
        for declared in range(4, fixed(len(whole))):
            for value in VALUES:
                expected = warning(declared) if declared == 4 and value == 'wireshark' else []
                with self.subTest(declared=declared, mimic=value):
                    packet = self.declared(whole, declared, value, expected)
                    if declared == 4:
                        self.reads_as_cut(packet, whole[:4], value)
                        continue
                    self.assertIsNone(packet.payload.info.get('__short_read__'))
                    self.assertEqual(packet.payload.info.data, whole[5:declared])

    def test_a_construction_short_of_the_fixed_part_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for length in range(4, fixed(len(WHOLE))):
            for value in VALUES:
                expected = rf'ICMP length {length} is short of the {fixed(length)}-octet fixed part'
                with self.subTest(length=length, mimic=value), mimic(value):
                    with reported() as messages, self.assertRaisesRegex(ProtocolError, expected):
                        ICMPv6.from_fields(type=154, checksum=WHOLE[2:4], body=WHOLE[4:length])
                    self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_a_whole_message_is_built_under_every_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                made = ICMPv6.from_fields(type=154, checksum=WHOLE[2:4], body=WHOLE[4:])
                self.assertEqual(bytes(made).hex(), WHOLE.hex())
            self.assertEqual(messages, [])

    def test_the_offsets_are_the_rfcs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.const import FMIPV6_OPTIONS_OFFSET

        # RFC 5568 sections 6.1.1 and 6.1.2, RFC 5268 sections 6.2.1 and 6.2.2
        self.assertEqual({int(subtype): octets for subtype, octets in FMIPV6_OPTIONS_OFFSET.items()},
                         {2: 8, 3: 8, 4: 8, 5: 8})


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(DeclaredShortTestCase):
    """Scapy itself reads no FMIPv6 message, as ``scapy`` has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_it_reads_no_fmipv6_message(self) -> None:
        from scapy.layers.inet6 import icmp6typescls, icmp6typesminhdrlen

        self.assertEqual((icmp6typesminhdrlen.get(154), 154 in icmp6typescls), (None, False))

    def test_each_frame(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Raw

        for declared in range(1, len(WHOLE) + 1):
            with self.subTest(declared=declared):
                self.assertIsInstance(Scapy_IPv6(mld_ipv6(WHOLE, declared)).payload, Raw)


if __name__ == '__main__':
    unittest.main()
