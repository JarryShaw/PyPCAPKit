# -*- coding: utf-8 -*-
"""An ND message its IPv6 Payload Length declares short of its fixed part reads as cut at that length.

GitHub issue #3516, found in #3515's cross-review. Behind IPv6 declaring fewer octets than lie ahead
of the options of a Router Solicitation, Router Advertisement, Neighbor Solicitation, Neighbor
Advertisement or Redirect (RFC 4861 sections 4.1 to 4.5), or of an Inverse Neighbor Discovery
Solicitation or Advertisement (RFC 3122 sections 2.1 and 2.2), with the whole message captured, the
fields past that length warned ``packet length < 0`` as an overrun. Unset, and under ``dpkt``, such a
message reads as the octets that length counts read on their own, cut there (#2880): ``Raw`` short of
the ICMPv6 header (#1170), the octets past the length the IPv6 trailer, and its frame rebuilds
byte-exactly. tshark 5.0.0 reads each field that length holds and marks the frame "Malformed Packet:
ICMPv6", so ``wireshark`` reads it as unset and warns of it on a parse and a rebuild (#3316);
``scapy`` keeps it ``Raw`` (#3488). A receiver discards such a message (RFC 4861 sections 6.1.1,
6.1.2, 7.1.1, 7.1.2 and 8.1; RFC 3122 sections 4.3.1 and 4.3.2), so one made short of its options is
refused under every value. Where Scapy is installed, it reads each such frame as ``scapy`` does, on
the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_SCAPY, VALUES, mimic, skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_scapy_cut_ahead_3471_unit import CutTestCase
from tests.protocols.internet.test_icmpv6_nd_address_lists_3416_unit import address, option
from tests.protocols.internet.test_icmpv6_nd_scapy_fixed_part_cut_3488_unit import FIXED, WHOLE

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): one process variable's switch at one site, and a sweep of every declared
#: length, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The values that read such a message as cut at the length its frame declares.
AS_UNSET = (None, 'dpkt')

#: What an Inverse Neighbor Discovery message carries past :data:`WHOLE`'s, as RFC 3122 sections 2.1
#: and 2.2 have it: a Target Link-layer Address option, then for an Advertisement a Target Address List.
REQUIRED = {141: bytes.fromhex('0201020000000002'),
            142: bytes.fromhex('0201020000000002') + option(10, 3, address(0))}


def warning(kind: int, length: int) -> 'list[str]':
    """What ``wireshark`` reports of a message of ``kind`` its frame declares ``length`` octets."""
    message = f'ICMPv6: [TypeNo {kind}] ICMP length {length} is short of the {len(FIXED[kind])}-octet fixed part'
    return [f'logged: {message}', f'warned: {message}']


def trailer(count: int, length: str = 'Payload Length') -> str:
    """What IPv6 warns of ``count`` octets past its ``length``, a Payload Length or a Jumbo Payload Length (#4323)."""
    noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
    return (f'IPv6: {count} {noun} past the {length} {verb} kept as a trailer, '
            f'though no specification places {pronoun} there')


def past(count: int, expected: 'list[str]') -> 'list[str]':
    """``expected``, the payload's, each kind then followed by IPv6's of ``count`` octets past its Payload Length."""
    if not count:
        return expected
    return [*(m for m in expected if m.startswith('logged: ')), f'logged: {trailer(count)}',
            *(m for m in expected if m.startswith('warned: ')), f'warned: {trailer(count)}']


class DeclaredShortTestCase(CutTestCase):
    """Helpers: read each message behind IPv6 declaring it short of its fixed part."""

    def declared(self, whole: bytes, declared: int, value: 'Optional[str]',
                 expected: 'list[str]') -> 'Any':
        """``whole`` behind IPv6 declaring ``declared`` octets, read reporting ``expected`` and IPv6's
        warning of its trailer, the octets past them, its frame rebuilding byte-exactly reporting them again."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        expected = past(len(whole) - declared, expected)
        with mimic(value):
            packet, messages = self.framed(whole, declared)
            self.assertEqual(messages, expected)
            self.assertEqual(packet.info.trailer.hex(), whole[declared:].hex())
            with reported() as messages:
                again = IPv6.from_data(packet.info)
                self.assertEqual(bytes(again).hex(), mld_ipv6(whole, declared).hex())
                self.assertEqual(again.info, packet.info)
            self.assertEqual(messages, expected)
        return packet

    def reads_as_cut(self, packet: 'Any', part: bytes, value: 'Optional[str]') -> None:
        """``packet`` holds ``part`` as an ICMPv6 message, read as ``part`` reads on its own, cut there."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertIsInstance(packet.payload, ICMPv6)
        self.assertIsNotNone(packet.payload.info.get('__short_read__'))
        with mimic(value):
            with reported() as messages:
                alone = ICMPv6(io.BytesIO(part), len(part))
            self.assertEqual(messages, [])
            self.assertEqual(packet.payload.info, alone.info)
            self.rebuilds(packet.payload, part)


class AsUnsetTests(DeclaredShortTestCase):
    """Unset and under ``dpkt``, such a message reads as cut at its declared length, silently."""

    def test_every_declared_length_inside_the_fixed_part(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for declared in range(1, len(FIXED[kind])):
                for value in AS_UNSET:
                    with self.subTest(kind=kind, declared=declared, mimic=value):
                        packet = self.declared(whole, declared, value, [])
                        if declared < 4:
                            # short of the ICMPv6 header, as a capture cut there is behind IPv6
                            self.assertNotIsInstance(packet.payload, ICMPv6)
                            self.assertEqual(bytes(packet.payload).hex(), whole[:declared].hex())
                            continue
                        self.reads_as_cut(packet, whole[:declared], value)

    def test_the_issues_frames(self) -> None:
        # a Router Solicitation its Payload Length declares 6 octets, a Neighbor Solicitation 20
        solicitation = bytes.fromhex('8700abcd00000000' '20010db8000000000000000000000001')
        for whole, declared in ((bytes.fromhex('8500abcd00000000'), 6), (solicitation, 20)):
            with self.subTest(kind=whole[0]):
                packet = self.declared(whole, declared, None, [])
                self.reads_as_cut(packet, whole[:declared], None)
        self.assertEqual(str(packet.payload.info.target_address), '2001:db8::')

    def test_a_capture_cutting_it_shorter_still(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for declared in range(5, len(FIXED[kind])):
                for captured in range(4, declared):
                    part = whole[:captured]
                    with self.subTest(kind=kind, declared=declared, captured=captured):
                        packet, messages = self.framed(part, declared)
                        self.assertEqual(messages, [])
                        self.assertIsInstance(packet.payload, ICMPv6)
                        self.assertIsNotNone(packet.payload.info.get('__short_read__'))
                        self.rebuilds(packet.payload, part)
                        self.frame_rebuilds(packet, part, declared)


class WiresharkTests(DeclaredShortTestCase):
    """Under ``wireshark``, such a message reads as unset, warned of on a parse and a rebuild."""

    def test_every_declared_length_inside_the_fixed_part(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for declared in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, declared=declared):
                    if declared < 4:
                        # kept as ``Raw`` silently, as unset keeps a cut inside the ICMPv6 header
                        packet = self.declared(whole, declared, 'wireshark', [])
                        self.assertNotIsInstance(packet.payload, ICMPv6)
                        continue
                    packet = self.declared(whole, declared, 'wireshark', warning(kind, declared))
                    with mimic(None):
                        unset, _ = self.framed(whole, declared)
                    self.assertEqual(packet.payload.info, unset.payload.info)
                    self.reads_as_cut(packet, whole[:declared], 'wireshark')

    def test_a_capture_cutting_it_shorter_still(self) -> None:
        for kind, whole in WHOLE.items():
            declared = len(FIXED[kind]) - 1
            with self.subTest(kind=kind), mimic('wireshark'):
                packet, messages = self.framed(whole[:4], declared)
                self.assertEqual(messages, warning(kind, declared))

    def test_a_cut_of_the_fixed_part_on_its_own_is_silent(self) -> None:
        # on its own the data is the octets captured, a cut rather than a declared length (#2880)
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, head in FIXED.items():
            for cut in range(1, len(head)):
                with self.subTest(kind=kind, cut=cut), mimic('wireshark'), reported() as messages:
                    ICMPv6(io.BytesIO(head[:cut]), cut)
                self.assertEqual(messages, [])


class ScapyTests(DeclaredShortTestCase):
    """Under ``scapy``, such a message is kept as ``Raw``, as #3488 keeps it."""

    def test_every_declared_length_inside_the_fixed_part(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for declared in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, declared=declared):
                    packet = self.declared(whole, declared, 'scapy', [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.assertEqual(bytes(packet.payload).hex(), whole[:declared].hex())


class ConstructionTests(CutTestCase):
    """A message made short of its options is refused under every value, warning nothing."""

    def test_a_body_short_of_the_fixed_part_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, head in FIXED.items():
            for octets in range(len(head) - 4):
                for value in VALUES:
                    expected = (rf'message cut short: {4 + octets} octet' if value == 'scapy' else
                                rf'ICMP length {4 + octets} is short of the {len(head)}-octet fixed part')
                    with self.subTest(kind=kind, octets=octets, mimic=value), mimic(value):
                        with reported() as messages, self.assertRaisesRegex(ProtocolError, expected):
                            ICMPv6.from_fields(type=kind, checksum=head[2:4], body=head[4:4 + octets])
                        self.assertEqual([item for item in messages if item.startswith('warned:')], [])

    def test_a_whole_message_is_built(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            whole += REQUIRED.get(kind, b'')
            for value in VALUES:
                with self.subTest(kind=kind, mimic=value), mimic(value):
                    with reported() as messages:
                        made = ICMPv6.from_fields(type=kind, checksum=whole[2:4], body=whole[4:])
                    self.assertEqual(messages, [])
                    self.assertEqual(bytes(made).hex(), whole.hex())


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(CutTestCase):
    """Scapy itself keeps the octets the Payload Length counts as ``Raw``, the rest its padding."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_every_declared_length_inside_the_fixed_part(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Padding, Raw

        for kind, whole in WHOLE.items():
            for declared in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, declared=declared), mimic('scapy'):
                    theirs = Scapy_IPv6(mld_ipv6(whole, declared)).payload
                    ours, _ = self.framed(whole, declared)
                    self.assertIsInstance(theirs, Raw)
                    self.assertEqual(theirs.load.hex(), bytes(ours.payload).hex())
                    self.assertIsInstance(theirs.payload, Padding)
                    self.assertEqual(theirs.payload.load.hex(), ours.info.trailer.hex())


if __name__ == '__main__':
    unittest.main()
