# -*- coding: utf-8 -*-
"""An MLD message its IPv6 Payload Length declares short of its fixed part reads as cut at that length.

GitHub issue #3523, the MLD twin of #3516, found in #3521's cross-review. Behind IPv6 declaring
fewer than the 24 octets of an MLDv1 Query, Report or Done (RFC 2710 section 3), or the 8 ahead of
an MLDv2 Report's records (RFC 9777 section 5.2), with the whole message captured, the fields past
that length warned ``packet length < 0`` as an overrun. The length of a received MLD message is the
one its IPv6 Payload Length gives (RFC 2710 section 3.7), so unset, and under ``dpkt``, which reads
no MLD message, such a message reads as the octets that length counts read on their own, cut there
(#2880): ``Raw`` short of the ICMPv6 header (#1170), the octets past the length the IPv6 trailer,
and its frame rebuilds byte-exactly. tshark 5.0.0 marks each such frame "Malformed Packet: ICMPv6",
so ``wireshark`` reads it as unset and warns of it on a parse and a rebuild (#3316); ``scapy``
keeps it ``Raw``, as Scapy 2.8.0's ``_IPv6GuessPayload`` reads fewer octets than
``icmp6typesminhdrlen`` gives as ``Raw``, an MLDv1 Report or Done the capture cuts there too. A
receiver takes an MLDv1 message of fewer than 24 octets for no valid one (RFC 2710 sections 5 and
6), so one made short of its fixed part is refused under every value. Where Scapy is installed, it
reads each such frame as ``scapy`` does, on the release CI pins alone (#3404). Every octet string is
built here.

"""
from __future__ import annotations

import unittest

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_scapy_cut_ahead_3471_unit import CutTestCase
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import DeclaredShortTestCase
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic

#: Test tier (#1958): one process variable's switch at one site, and a sweep of every declared
#: length, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The values that read such a message as cut at the length its frame declares.
AS_UNSET = (None, 'dpkt')

#: Every value.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The group each message names, ff02::1.
GROUP = bytes.fromhex('ff02' + '00' * 13 + '01')

#: Each MLD message whole: an MLDv1 Query, Report and Done (RFC 2710 section 3), and an MLDv2 Report
#: of one record of one source (RFC 9777 section 5.2).
WHOLE = {
    130: bytes.fromhex('8200abcd27100000') + GROUP,
    131: bytes.fromhex('8300abcd00000000') + GROUP,
    132: bytes.fromhex('8400abcd00000000') + GROUP,
    143: bytes.fromhex('8f00abcd00000001' '04000001') + GROUP + bytes.fromhex('fe80' + '00' * 13 + '01'),
}

#: Each message's fixed part: 24 octets of an MLDv1 message, 8 of an MLDv2 Report.
FIXED = {kind: whole[:24 if kind != 143 else 8] for kind, whole in WHOLE.items()}


def warning(kind: int, length: int) -> 'list[str]':
    """What ``wireshark`` reports of a message of ``kind`` its frame declares ``length`` octets."""
    message = f'ICMPv6: [TypeNo {kind}] ICMP length {length} is short of the {len(FIXED[kind])}-octet fixed part'
    return [f'logged: {message}', f'warned: {message}']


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
        # a Query and a Report of 20 zero octets past their header, declared 6 and 10, and an MLDv2
        # Report of 16 past its 8, declared 6
        query, report = bytes.fromhex('8200abcd') + bytes(20), bytes.fromhex('8300abcd') + bytes(20)
        for whole, declared in ((query, 6), (report, 10), (bytes.fromhex('8f00abcd00000001') + bytes(16), 6)):
            with self.subTest(kind=whole[0]):
                packet = self.declared(whole, declared, None, [])
                self.reads_as_cut(packet, whole[:declared], None)
        self.assertEqual(packet.payload.info.version, 2)

    def test_a_query_of_24_octets_is_mldv1s(self) -> None:
        # the 24 octets of an MLDv1 Query hold its fixed part whole (RFC 9777 section 8.1)
        whole = WHOLE[130] + bytes.fromhex('027d0000')
        packet = self.declared(whole, 24, None, [])
        self.assertIsNone(packet.payload.info.get('__short_read__'))
        self.assertEqual(packet.payload.info.version, 1)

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

    def test_a_capture_cut_of_the_fixed_part_is_silent(self) -> None:
        # the capture, not the frame, ends the message: the built-in short read (#2880)
        for kind, whole in WHOLE.items():
            for cut in range(4, len(FIXED[kind])):
                with self.subTest(kind=kind, cut=cut), mimic('wireshark'):
                    packet, messages = self.framed(whole[:cut], len(whole))
                    self.assertEqual(messages, [])
                    self.assertIsNotNone(packet.payload.info.get('__short_read__'))


class ScapyTests(DeclaredShortTestCase):
    """Under ``scapy``, such a message is kept as ``Raw``, as is one the capture cuts there."""

    def test_every_declared_length_inside_the_fixed_part(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for declared in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, declared=declared):
                    packet = self.declared(whole, declared, 'scapy', [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.assertEqual(bytes(packet.payload).hex(), whole[:declared].hex())

    def test_an_mldv1_report_or_done_the_capture_cuts(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in (131, 132):
            for cut in range(1, 24):
                part = WHOLE[kind][:cut]
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    packet, messages = self.framed(part, 24)
                    self.assertEqual(messages, [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.assertEqual(bytes(packet.payload).hex(), part.hex())
                    self.frame_rebuilds(packet, part, 24)
                    if cut >= 4:
                        with self.assertRaisesRegex(ProtocolError, rf'message cut short: {cut} octet'):
                            ICMPv6(part)


class ConstructionTests(CutTestCase):
    """A message made short of its fixed part is refused under every value, warning nothing."""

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

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for declared in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, declared=declared), mimic('scapy'):
                    theirs = Scapy_IPv6(mld_ipv6(whole, declared)).payload
                    ours, _ = self.framed(whole, declared)
                    self.assertIsInstance(theirs, Raw)
                    self.assertNotIsInstance(ours.payload, ICMPv6)
                    self.assertEqual(theirs.load.hex(), bytes(ours.payload).hex())
                    self.assertIsInstance(theirs.payload, Padding)
                    self.assertEqual(theirs.payload.load.hex(), ours.info.trailer.hex())

    def test_an_mldv1_report_or_done_the_capture_cuts(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Raw

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind in (131, 132):
            for cut in range(1, 24):
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    theirs = Scapy_IPv6(mld_ipv6(WHOLE[kind][:cut], 24)).payload
                    ours, _ = self.framed(WHOLE[kind][:cut], 24)
                    self.assertIsInstance(theirs, Raw)
                    self.assertNotIsInstance(ours.payload, ICMPv6)
                    self.assertEqual(theirs.load.hex(), bytes(ours.payload).hex())


if __name__ == '__main__':
    unittest.main()
