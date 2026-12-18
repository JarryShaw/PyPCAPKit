# -*- coding: utf-8 -*-
"""The ICMPv6 SEND Certification Path messages, types 148 and 149, read and made. C.f. #3751.

Types 148 and 149 are SEND's Certification Path Solicitation and Advertisement (RFC 3971 sections
6.4.1 and 6.4.2). #2560's generator pins one message of each; this module checks each against its
layout, the rules of the ICMPv6 page's Mimic Mode rows under each ``PCAPKIT_MIMIC`` value, and a
message its frame declares, or a construction makes, short of its fixed part, read as #3516 reads a
Neighbor Discovery one. Where Scapy is installed, it reads neither of them, on the release CI pins
alone (#3404). Every octet string is built here.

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

#: Undecoded: a Trust Anchor option naming ``ab`` and a Certificate option (RFC 3971 sections
#: 6.4.3 and 6.4.4).
TA = bytes.fromhex('0f01' '0202') + b'ab' + bytes(2)
CERT = bytes.fromhex('1001' '0100' '30020500')

#: Type -> the message, its checksum ``abcd``; the data model it reads into, and its fields.
MESSAGES = {
    148: (bytes.fromhex('9400abcd' '1234ffff') + TA, 'CertificationPathSolicitation',
          {'id': 0x1234, 'component': 0xFFFF}),
    149: (bytes.fromhex('9500abcd' '1234' '0001' '0000' '0000') + CERT, 'CertificationPathAdvertisement',
          {'id': 0x1234, 'all_components': 1, 'component': 0, 'reserved': bytes(2)}),
}

#: Type -> the keywords its maker builds the message of from.
FIELDS = {
    148: {'id': 0x1234, 'component': 0xFFFF, 'options': [TA]},
    149: {'id': 0x1234, 'all_components': 1, 'options': [CERT]},
}

#: Type -> the Types of the options it reads, none of them decoded.
OPTIONS = {148: [15], 149: [16]}

#: Type -> the octets ahead of its options, the ICMPv6 header's included (RFC 3971 sections
#: 6.4.1 and 6.4.2).
FIXED = {148: 8, 149: 12}


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


def coded(kind: int, code: int, identifier: int = 0x1234) -> bytes:
    """The message of ``kind`` with ``code`` and ``identifier``."""
    whole = MESSAGES[kind][0]
    return bytes([kind, code]) + whole[2:4] + identifier.to_bytes(2, 'big') + whole[6:]


class LayoutTests(DeclaredShortTestCase):
    """Each message reads into its RFC's fields, and builds from them byte-exactly."""

    def test_each_message_reads_as_its_rfc_lays_it_out(self) -> None:
        for kind, (whole, name, fields) in MESSAGES.items():
            with self.subTest(kind=kind), collect_protocol_warnings() as messages:
                layer = parse(whole)
                info = layer.info
                self.assertEqual((type(info).__name__, info.type, info.code), (name, kind, 0))
                self.assertEqual({key: info[key] for key in fields}, fields)
                self.assertEqual([int(code) for code in info.options], OPTIONS[kind])
                self.rebuilds(layer, whole)
            self.assertEqual(messages, [])

    def test_each_maker_builds_its_message(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, body in FIELDS.items():
            whole = MESSAGES[kind][0]
            for type_ in (kind, Type(kind)):
                with self.subTest(kind=kind, type=type_), collect_protocol_warnings() as messages:
                    made = ICMPv6.from_fields(type=type_, checksum=whole[2:4], body=dict(body))
                    self.assertEqual(bytes(made).hex(), whole.hex())
                    made = ICMPv6.from_fields(type=type_, checksum=whole[2:4], body=whole[4:])
                    self.assertEqual(bytes(made).hex(), whole.hex())
                self.assertEqual(messages, [])


CPS, CPA = 'ICMPv6: [TypeNo 148]', 'ICMPv6: [TypeNo 149]'

#: Case -> the message, what a parse warns of unset, and what each value that differs does
#: with it: ``[]`` reads and builds it silently.
RULES = {
    # Wireshark and dpkt read a Code unchecked; Scapy reads no Certification Path message.
    'solicitation code': (coded(148, 1), [f'{CPS} invalid code: 1, not 0'], {'wireshark': [], 'dpkt': []}),
    'advertisement code': (coded(149, 2), [f'{CPA} invalid code: 2, not 0'], {'wireshark': [], 'dpkt': []}),
    'solicitation identifier': (coded(148, 0, 0), [f'{CPS} invalid identifier: 0'], {'wireshark': []}),
}


class RuleTests(DeclaredShortTestCase):
    """The rules of the Mimic Mode rows, under each value."""

    def test_the_rules_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, strict, loose) in RULES.items():
            refused = f'^{re.escape(strict[0])}$'
            for value in VALUES:
                expected = loose.get(value, strict)  # type: ignore[call-overload]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((bytes(rebuilt).hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, refused):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((bytes(made).hex(), messages), (packet.hex(), []))

    def test_a_cut_is_not_checked(self) -> None:
        # a Solicitation the capture cuts inside its zero Identifier, behind IPv6 and on its own
        whole = coded(148, 0, 0)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                packet, messages = self.framed(whole[:5], len(whole))
                self.assertEqual(messages, [])
                self.frame_rebuilds(packet, whole[:5], len(whole))
                with reported() as messages:
                    layer = parse(whole[:5])
                self.assertEqual(messages, [])
                self.rebuilds(layer, whole[:5])


def warning(kind: int, length: int) -> 'list[str]':
    """What ``wireshark`` reports of a message of ``kind`` its frame declares ``length`` octets."""
    message = f'ICMPv6: [TypeNo {kind}] ICMP length {length} is short of the {FIXED[kind]}-octet fixed part'
    return [f'logged: {message}', f'warned: {message}']


class DeclaredShortTests(DeclaredShortTestCase):
    """A message its frame declares short of its fixed part reads as #3516 reads an ND one."""

    def sweep(self) -> 'Any':
        """Each message, and each length short of its fixed part."""
        for kind, (whole, _, _) in MESSAGES.items():
            for declared in range(1, FIXED[kind]):
                yield kind, whole, declared

    def test_as_unset_and_under_dpkt_and_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # Scapy reads neither of these messages, so ``scapy`` reads one so short as unset does
        for kind, whole, declared in self.sweep():
            for value in (None, 'dpkt', 'scapy'):
                with self.subTest(kind=kind, declared=declared, mimic=value):
                    packet = self.declared(whole, declared, value, [])
                    if declared < 4:
                        # short of the ICMPv6 header, as a capture cut there is behind IPv6
                        self.assertNotIsInstance(packet.payload, ICMPv6)
                        continue
                    self.reads_as_cut(packet, whole[:declared], value)

    def test_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole, declared in self.sweep():
            with self.subTest(kind=kind, declared=declared):
                if declared < 4:
                    packet = self.declared(whole, declared, 'wireshark', [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    continue
                packet = self.declared(whole, declared, 'wireshark', warning(kind, declared))
                self.reads_as_cut(packet, whole[:declared], 'wireshark')

    def test_a_construction_short_of_the_fixed_part_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, (whole, _, _) in MESSAGES.items():
            for length in range(4, FIXED[kind]):
                for value in VALUES:
                    expected = rf'ICMP length {length} is short of the {FIXED[kind]}-octet fixed part'
                    with self.subTest(kind=kind, length=length, mimic=value), mimic(value):
                        with reported() as messages, self.assertRaisesRegex(ProtocolError, expected):
                            ICMPv6.from_fields(type=kind, checksum=whole[2:4], body=whole[4:length])
                        self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_a_whole_message_is_built_under_every_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, (whole, _, _) in MESSAGES.items():
            for value in VALUES:
                with self.subTest(kind=kind, mimic=value), mimic(value), reported() as messages:
                    made = ICMPv6.from_fields(type=kind, checksum=whole[2:4], body=whole[4:])
                    self.assertEqual(bytes(made).hex(), whole.hex())
                self.assertEqual(messages, [])

    def test_the_offsets_are_the_rfcs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.const import SEND_OPTIONS_OFFSET

        self.assertEqual({int(kind): octets for kind, octets in SEND_OPTIONS_OFFSET.items()}, {148: 8, 149: 12})


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(DeclaredShortTestCase):
    """Scapy itself reads neither of these messages, as ``scapy`` has it."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_it_reads_neither_of_them(self) -> None:
        from scapy.layers.inet6 import icmp6typescls, icmp6typesminhdrlen

        self.assertEqual({kind: icmp6typesminhdrlen.get(kind) for kind in MESSAGES}, dict.fromkeys(MESSAGES))
        self.assertEqual([kind for kind in MESSAGES if kind in icmp6typescls], [])

    def test_each_frame(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Raw

        for kind, (whole, _, _) in MESSAGES.items():
            for declared in range(1, len(whole) + 1):
                with self.subTest(kind=kind, declared=declared):
                    self.assertIsInstance(Scapy_IPv6(mld_ipv6(whole, declared)).payload, Raw)


if __name__ == '__main__':
    unittest.main()
