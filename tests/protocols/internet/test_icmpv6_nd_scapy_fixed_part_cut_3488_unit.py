# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, an ND message cut inside its fixed part reads as Scapy 2.8.0 reads it.

GitHub issue #3488, after #3450, #3496, #3498 and #3499, as #3471 is for MLDv2. Scapy 2.8.0's
``IPv6.extract_padding`` (``scapy/layers/inet6.py``) gives the octets captured, up to those ``plen``
counts, as the whole message, and ``_IPv6GuessPayload`` reads fewer than ``icmp6typesminhdrlen``
gives for its type as ``Raw``; given them on their own, the type's class raises at the first field
they do not hold. Those minimums are the octets ahead of the options: 8 of a Router
Solicitation, 16 of a Router Advertisement, 24 of a Neighbor Solicitation or Advertisement and 40 of
a Redirect (RFC 4861 sections 4.1 to 4.5), and 8 of an Inverse Neighbor Discovery Solicitation or
Advertisement (RFC 3122 sections 2.1 and 2.2). Under ``scapy``, such a message is refused, so behind
IPv6 it is kept as ``Raw``, silently, whether the capture cuts it or its frame declares it so short;
the frame rebuilds byte-exactly. A header ``from_data`` makes from a data model another value read
cut rebuilds as that parse read it. Every other value keeps the built-in short read. Where Scapy is
installed, it reads every cut as the mimic does, on the release CI pins alone (#3404). Every octet
string is built here.

"""
from __future__ import annotations

import io
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import skip_unless_pinned
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_mldv2_scapy_cut_ahead_3471_unit import CutTestCase
from tests.protocols.internet.test_icmpv6_nd_code_3472_unit import message as coded
from tests.protocols.internet.test_icmpv6_nd_scapy_capture_cut_3450_unit import SOLICITATION
from tests.protocols.internet.test_icmpv6_nd_scapy_even_length_3498_unit import ADVERTISEMENT
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import HAS_SCAPY, SLLA, mimic
from tests.protocols.internet.test_icmpv6_scapy_link_layer_address_3415_unit import HEADS

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): one process variable's switch at one site, and a sweep of every cut,
#: interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The values other than ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: Each message ahead of its options, by its type: RFC 4861's and RFC 3122's.
FIXED = {
    **{head[0]: head for head in HEADS.values()},
    SOLICITATION[0]: SOLICITATION,
    ADVERTISEMENT[0]: ADVERTISEMENT,
}

#: Each message, closed with a Source Link-Layer Address option (RFC 4861 section 4.6.1).
WHOLE = {kind: head + SLLA for kind, head in FIXED.items()}


class ScapyTests(CutTestCase):
    """Under ``scapy``, a message cut inside its fixed part is refused, and ``Raw`` behind IPv6."""

    def refused(self, part: bytes, declared: int) -> None:
        """``part``, behind IPv6 declaring ``declared`` octets, is ``Raw`` and silent; on its own, refused."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        packet, messages = self.framed(part, declared)
        self.assertEqual(messages, [])
        self.assertNotIsInstance(packet.payload, ICMPv6)
        self.assertEqual(bytes(packet.payload).hex(), part.hex())
        self.frame_rebuilds(packet, part, declared)
        fixed = len(FIXED[part[0]])
        with reported(), self.assertRaisesRegex(
                ProtocolError, rf'message cut short: {len(part)} octet\(s\) hold no {fixed}-octet fixed part'):
            ICMPv6(io.BytesIO(part), len(part))

    def test_every_cut_inside_the_fixed_part(self) -> None:
        for kind, whole in WHOLE.items():
            for cut in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    self.refused(whole[:cut], len(whole))

    def test_a_message_its_frame_declares_short_of_its_fixed_part(self) -> None:
        # ``extract_padding`` keeps the octets ``plen`` counts, so Scapy reads these as ``Raw`` too
        for kind, whole in WHOLE.items():
            for cut in range(1, len(FIXED[kind])):
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    self.refused(whole[:cut], cut)

    def test_the_issues_frames(self) -> None:
        # a Router Solicitation cut at 4 or 6 octets and a Neighbor Solicitation at 4, 6 or 12, Code 1
        for kind, cuts in ((133, (4, 6)), (135, (4, 6, 12))):
            whole = coded(kind, 1)
            for cut in cuts:
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    self.refused(whole[:cut], len(whole))

    def test_the_fixed_part_reads(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            head = FIXED[kind]
            with self.subTest(kind=kind), mimic('scapy'):
                packet, messages = self.framed(head, len(whole))
                self.assertEqual(messages, [])
                self.assertIsInstance(packet.payload, ICMPv6)
                self.assertEqual((packet.payload.info.type, len(packet.payload.info.options)), (kind, 0))
                self.assertIsNotNone(packet.payload.info.get('__short_read__'))
                self.rebuilds(packet.payload, head)
                self.frame_rebuilds(packet, head, len(whole))
                with reported() as messages:
                    layer = ICMPv6(io.BytesIO(head), len(head))
                self.assertEqual(messages, [])
                self.assertIsNone(layer.info.get('__short_read__'))
                self.rebuilds(layer, head)

    def test_a_whole_message_is_the_control(self) -> None:
        for kind, whole in WHOLE.items():
            with self.subTest(kind=kind), mimic('scapy'):
                packet, messages = self.framed(whole, len(whole))
                self.assertEqual(messages, [])
                self.assertEqual(list(packet.payload.info.options), [1])
                self.assertIsNone(packet.payload.info.get('__short_read__'))
                self.rebuilds(packet.payload, whole)

    def test_a_cut_data_model_rebuilds_as_its_parse_read_it(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for kind, whole in WHOLE.items():
            part = whole[:6]
            with mimic(None):
                packet, _ = self.framed(part, len(whole))
                alone = ICMPv6(io.BytesIO(part), len(part))
            with self.subTest(kind=kind), mimic('scapy'):
                self.rebuilds(packet.payload, part)
                self.rebuilds(alone, part)
                # the frame reads its payload's octets again, as ``scapy`` reads them: ``Raw``
                with reported() as messages:
                    again = IPv6.from_data(packet.info)
                self.assertEqual(messages, [])
                self.assertEqual(bytes(again).hex(), mld_ipv6(part, len(whole)).hex())
                self.assertNotIsInstance(again.payload, ICMPv6)

    def test_the_offsets_are_the_rfcs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.const import ND_MESSAGE_TYPES, ND_OPTIONS_OFFSET

        self.assertEqual(set(ND_OPTIONS_OFFSET), set(ND_MESSAGE_TYPES))
        self.assertEqual({int(kind): octets for kind, octets in ND_OPTIONS_OFFSET.items()},
                         {kind: len(head) for kind, head in FIXED.items()})


class TheOthersTests(CutTestCase):
    """Every other value keeps the built-in short read of a cut inside the fixed part."""

    def test_the_others_keep_the_short_read(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for cut in range(1, len(FIXED[kind])):
                part = whole[:cut]
                for value in OTHERS:
                    with self.subTest(kind=kind, cut=cut, mimic=value), mimic(value):
                        packet, messages = self.framed(part, len(whole))
                        self.assertEqual(messages, [])
                        # the ICMPv6 header the capture ends inside is kept as ``Raw``, as for any message
                        self.assertEqual(isinstance(packet.payload, ICMPv6), cut >= 4)
                        if cut >= 4:
                            self.assertEqual(packet.payload.info.type, kind)
                            self.assertIsNotNone(packet.payload.info.get('__short_read__'))
                            self.rebuilds(packet.payload, part)
                        self.frame_rebuilds(packet, part, len(whole))
                        with reported() as messages:
                            layer = ICMPv6(io.BytesIO(part), len(part))
                        self.assertEqual(messages, [])
                        self.assertIsNotNone(layer.info.get('__short_read__'))
                        self.rebuilds(layer, part)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(CutTestCase):
    """Scapy itself reads each cut as the mimic does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_its_minimums_are_the_offsets(self) -> None:
        from scapy.layers.inet6 import icmp6typesminhdrlen

        from pcapkit.protocols.internet.icmpv6.const import ND_OPTIONS_OFFSET

        for kind, octets in ND_OPTIONS_OFFSET.items():
            with self.subTest(kind=kind):
                self.assertEqual(icmp6typesminhdrlen[int(kind)], octets)

    def test_every_cut(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import icmp6typescls
        from scapy.packet import Raw

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole in WHOLE.items():
            for cut in range(1, len(whole) + 1):
                part = whole[:cut]
                # past the fixed part, only the capture cuts: an option running past the message is another site
                for declared in {len(whole), cut} if cut <= len(FIXED[kind]) else {len(whole)}:
                    with self.subTest(kind=kind, cut=cut, declared=declared), mimic('scapy'):
                        theirs = Scapy_IPv6(mld_ipv6(part, declared)).payload
                        ours = self.framed(part, declared)[0].payload
                        if cut < len(FIXED[kind]):
                            self.assertIsInstance(theirs, Raw)
                            self.assertNotIsInstance(ours, ICMPv6)
                            self.assertEqual(theirs.load.hex(), bytes(ours).hex())
                            # on its own, its class raises at the first field the octets do not hold
                            with self.assertRaises(struct.error):
                                icmp6typescls[kind](part)
                            continue
                        self.assertIs(type(theirs), icmp6typescls[kind])
                        self.assertIsInstance(ours, ICMPv6)
                        self.assertEqual((ours.info.type, ours.info.code), (theirs.type, theirs.code))


if __name__ == '__main__':
    unittest.main()
