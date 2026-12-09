# -*- coding: utf-8 -*-
"""Under ``scapy``, an ND option running past a message its frame holds whole reads as Scapy 2.8.0 reads it.

GitHub issue #3517, found in #3515's cross-review. Scapy reads a Neighbor Discovery message whose
option runs past it from the octets the message holds: IPv6 declaring 13 octets of a Router
Solicitation and a Source Link-Layer Address option cut after 5 octets reads as ``ICMPv6ND_RS /
Raw``. Under ``scapy``, such an option, other than an RDNSS or Address List option (#3499), reads as
where the capture cuts the message at its end (#3450): the option its class cannot read, kept as
``Raw``, read as that option cut short, a short read where the message ends inside the octets the
option is read by, and refused where that reading is, as for an option of Length 0 (RFC 4861
section 4.6). So is an option whose Length is short of the fields Scapy reads it by, the message
ending inside them, at every length the frame declares past the capture (#3521's cross-review).
The other values refuse it, as tshark 5.0.0 ends it "Malformed Packet", but for a DNSSL option
ending inside its padding, which ``wireshark`` reads as cut there (#3524). Where Scapy is
installed, it reads each such frame as ``scapy`` does, on the release CI pins alone (#3404). Every
octet string but the cross-review's is built here.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_scapy_cut_ahead_3471_unit import CutTestCase
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, mimic

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site, and a sweep of every cut,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Router Solicitation (RFC 4861 section 4.1), ahead of its options.
SOLICITATION = bytes.fromhex('8500abcd00000000')

#: A Neighbor Advertisement (RFC 4861 section 4.4), ahead of its options.
ADVERTISEMENT = bytes.fromhex('8800abcde0000000' 'fe800000000000000000000000000001')

#: A Redirect (RFC 4861 section 4.5), ahead of its options.
REDIRECT = bytes.fromhex('8900abcd00000000' 'fe800000000000000000000000000001'
                         '20010db8000000000000000000000001')

#: An option of each Type the ND reader decodes, but the address lists, then one of a Type only
#: Scapy decodes and one of a Type neither does, each of its natural Length.
OPTIONS = {
    1: bytes.fromhex('0101020000000001'),
    2: bytes.fromhex('0201020000000002'),
    3: bytes.fromhex('030440c000000e10000007080000000020010db8000000000000000000000000'),
    4: bytes.fromhex('04020000000000006000000000003a40'),
    5: bytes.fromhex('05010000000005dc'),
    6: bytes.fromhex('0601000000000000'),
    7: bytes.fromhex('07010000000003e8'),
    8: bytes.fromhex('0801000000010708'),
    14: bytes.fromhex('0e01a1a2a3a4a5a6'),
    24: bytes.fromhex('1802400800000e1020010db800000000'),
    26: bytes.fromhex('1a01000000000000'),
    31: bytes.fromhex('1f02000000000e1003636f6d00000000'),
    37: bytes.fromhex('2502') + b'https://a.b/xy',
    38: bytes.fromhex('2602070820010db80000000000000000'),
    200: bytes.fromhex('c801000000000000'),
}

#: Each option Scapy reads by its fields, of one Length more than its fields, zeros after them.
LONG = {kind: bytes([kind, OPTIONS[kind][1] + 1]) + OPTIONS[kind][2:] + bytes(8) for kind in (1, 3, 5, 7, 8, 38)}


#: The cross-review's frames: a Router Solicitation and a Redirect, each ending with a Prefix
#: Information option of Length 1 and an option cut after it.
REVIEWED = (
    (bytes.fromhex('8500abcd00000000' '0301f7a11bc62c52' 'c801cf64f2'), 8),
    (bytes.fromhex('8900abcd') + bytes(36) + bytes.fromhex('0301be2c09a2490d' '25015e419b96'), 40),
)

#: The extra declared octets a frame's capture cuts the message ahead of.
EXCESS = (1, 5, 19, 30)

#: Each message ending inside the padding of the DNSSL option of :data:`OPTIONS`, past its name.
PADDED = {SOLICITATION + OPTIONS[31][:held] for held in (14, 15)}


def inside() -> 'Iterator[tuple[bytes, int]]':
    """Each message ending inside the fields of an option its Length is short of.

    The cross-review's frames; then a Prefix Information option of Lengths 1 to 3, and a PREF64
    option of Length 1, each followed by an option of Type 200 and MTU options, the Router
    Solicitation ending after each octet from the first past its Length to the last but one of its
    fields. Yields the message and where the option begins.

    """
    yield from REVIEWED
    for kind, length in ((3, 1), (3, 2), (3, 3), (38, 1)):
        option = bytes([kind, length]) + OPTIONS[kind][2:8 * length] + OPTIONS[200] + OPTIONS[5] * 3
        for held in range(8 * length + 1, len(OPTIONS[kind])):
            yield SOLICITATION + option[:held], len(SOLICITATION)


def ends() -> 'Iterator[tuple[bytes, int, bool]]':
    """Each message ending inside an option of :data:`OPTIONS` or :data:`LONG`.

    Each option follows the Router Solicitation, the message ending after each of its octets but
    the last; and a Target Link-layer Address option the Neighbor Advertisement, and a Redirected
    Header option the Redirect. Yields the message, the octets to the end of the option, and
    whether the message ends with the fields of one of :data:`LONG`.

    """
    heads = [(SOLICITATION, option, None) for option in OPTIONS.values()]
    heads += [(SOLICITATION, option, len(OPTIONS[kind])) for kind, option in LONG.items()]
    heads += [(ADVERTISEMENT, OPTIONS[2], None), (REDIRECT, OPTIONS[4], None)]
    for head, option, fields in heads:
        for held in range(1, len(option)):
            yield head + option[:held], len(head) + len(option), held == fields


class PastTheMessageTestCase(CutTestCase):
    """Helpers: read a message its frame holds whole, and where the capture cuts it at its end."""

    def held(self, raw: bytes, value: 'Optional[str]') -> 'Any':
        """``raw`` behind IPv6 declaring it whole, read silently, its frame rebuilding byte-exactly."""
        with mimic(value):
            packet, messages = self.framed(raw, len(raw))
            self.assertEqual(messages, [])
            self.frame_rebuilds(packet, raw, len(raw))
        return packet.payload

    def cut(self, raw: bytes, declared: int) -> 'Any':
        """``raw`` behind IPv6 declaring ``declared`` octets, the capture cutting it after ``raw``."""
        with mimic('scapy'):
            packet, messages = self.framed(raw, declared)
        self.assertEqual(messages, [])
        return packet.payload


class ScapyTests(PastTheMessageTestCase):
    """Under ``scapy``, each message reads as where the capture cuts it at its end."""

    def test_the_issue_frame(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        raw = SOLICITATION + bytes.fromhex('0101020000')
        layer = self.held(raw, 'scapy')
        self.assertIsInstance(layer, ICMPv6)
        self.assertEqual([int(key) for key, _ in layer.info.options.items(multi=True)], [1])
        # the message's 9 octets past the ICMPv6 header, the option cut after 5
        self.assertEqual(layer.info.get('__short_read__'), ('data', 9))
        with mimic('scapy'):
            self.rebuilds(layer, raw)

    def test_as_the_capture_cut_reads_it(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for raw, declared, with_fields in ends():
            with self.subTest(raw=raw.hex()):
                layer, cut = self.held(raw, 'scapy'), self.cut(raw, declared)
                if not isinstance(cut, ICMPv6):
                    # refused as the capture cut is, its octets kept quietly
                    self.assertNotIsInstance(layer, ICMPv6)
                    self.assertEqual(bytes(layer).hex(), raw.hex())
                    continue
                self.assertIsInstance(layer, ICMPv6)
                self.assertEqual(layer.info.options, cut.info.options)
                # the cut's short read where it ends inside an option, none where it ends with its fields
                recorded = cut.info.get('__short_read__')
                self.assertIsNotNone(recorded)
                self.assertEqual(layer.info.get('__short_read__'), None if with_fields else recorded)
                with mimic('scapy'):
                    self.rebuilds(layer, raw)

    def test_an_option_of_length_0_after_one_read_by_its_fields(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, option in LONG.items():
            fields = len(OPTIONS[kind])
            for held in range(fields + 2, len(option)):
                raw = SOLICITATION + option[:held]
                with self.subTest(kind=kind, held=held):
                    layer = self.held(raw, 'scapy')
                    self.assertNotIsInstance(layer, ICMPv6)
                    self.assertEqual(bytes(layer).hex(), raw.hex())

    def test_one_its_length_is_short_of_the_fields_of(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for raw, _ in inside():
            for extra in (0, *EXCESS):
                with self.subTest(raw=raw.hex(), extra=extra):
                    layer = self.cut(raw, len(raw) + extra) if extra else self.held(raw, 'scapy')
                    # read cut short, it does not rebuild as captured, as its maker writes the
                    # Length RFC 4861 section 4.6.2 and RFC 8781 section 4 fix
                    self.assertNotIsInstance(layer, ICMPv6)
                    self.assertEqual(bytes(layer).hex(), raw.hex())


class TheOtherValuesTests(PastTheMessageTestCase):
    """Under the other values, each message is refused, as before."""

    def test_each_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for raw, _, _ in ends():
            for value in (None, 'wireshark', 'dpkt'):
                if value == 'wireshark' and raw in PADDED:
                    # read as cut inside the padding, as tshark reads it (#3524)
                    continue
                with self.subTest(raw=raw.hex(), mimic=value):
                    layer = self.held(raw, value)
                    self.assertNotIsInstance(layer, ICMPv6)
                    self.assertEqual(bytes(layer).hex(), raw.hex())


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(PastTheMessageTestCase):
    """Scapy itself reads each option ``scapy`` reads, and keeps as ``Raw`` each it reads cut short."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_each_message(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import NoPayload, Raw

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for raw, declared, _ in ends():
            if not isinstance(self.cut(raw, declared), ICMPv6):
                # where pcapkit refuses the capture cut's reading, as for an option of Length 0
                continue
            with self.subTest(raw=raw.hex()):
                layer = self.held(raw, 'scapy')
                self.assertIsInstance(layer, ICMPv6)
                theirs = []  # type: list[tuple[int, bool]]
                item = Scapy_IPv6(mld_ipv6(raw, len(raw))).payload.payload
                while not isinstance(item, NoPayload):
                    theirs.append((item.load[0], True) if isinstance(item, Raw) else (item.type, False))
                    item = item.payload
                ours = [int(key) for key, _ in layer.info.options.items(multi=True)]
                self.assertEqual([kind for kind, _ in theirs], ours)
                # octets Scapy keeps as ``Raw`` end the message, which ``scapy`` reads as cut there
                kept = [index for index, (_, raw_kept) in enumerate(theirs) if raw_kept]
                self.assertIn(kept, ([], [len(theirs) - 1]))
                if kept:
                    self.assertIsNotNone(layer.info.get('__short_read__'))

    def test_the_octets_from_one_its_length_is_short_of_the_fields_of(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import NoPayload, Raw

        for raw, start in inside():
            with self.subTest(raw=raw.hex()):
                item = Scapy_IPv6(mld_ipv6(raw, len(raw))).payload.payload
                # the octets from the option to the end of the message, which ``scapy`` refuses
                self.assertIsInstance(item, Raw)
                self.assertEqual(bytes(item.load).hex(), raw[start:].hex())
                self.assertIsInstance(item.payload, NoPayload)


if __name__ == '__main__':
    unittest.main()
