# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, a message ending inside a DNSSL option's padding reads as cut there.

GitHub issue #3524, found in #3521's cross-review. A DNS Search List option holds its names, then
zeros to a whole unit of 8 octets (RFC 8106 section 5.2). In Wireshark 5.0.0,
``dissect_icmpv6_nd_opt`` in ``epan/dissectors/packet-icmpv6.c`` reads the octet past the names and,
finding it zero, adds the rest of the option as its padding, an ``FT_NONE`` item whose length
``proto_tree_add_item`` clamps to the octets left: so tshark reads a message its IPv6 Payload
Length declares ending inside the padding as the names, then the padding cut, with no expert info,
and marks one ending ahead of the padding, where the octet it reads is missing, "Malformed Packet".
Under ``wireshark``, every such message was kept as ``Raw``, and the names of an option the capture
cut were read from the wrong offset. Instead, the first reads as the octets its frame declares read,
cut there, silently, and its frame rebuilds byte-exactly; the second is kept as ``Raw``; and a
capture cut inside the padding reads as unset reads it. The other values read either as #3516 and
#3517 read it. Every octet string is built here.

"""
from __future__ import annotations

import unittest

from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import DeclaredShortTestCase
from tests.protocols.internet.test_icmpv6_scapy_address_lists_3407_unit import mimic

#: Test tier (#1958): one process variable's switch at one site, and a sweep of every declared
#: end, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Router Solicitation (RFC 4861 section 4.1).
RS = bytes.fromhex('8500abcd00000000')

#: Each Router Solicitation holding one DNSSL option of Lifetime 256, by its names: ``a.b`` at
#: octets 16 to 20, then 3 octets of padding; and ``a`` and ``b`` at octets 16 to 21, then 10.
MESSAGES = {
    ('a.b.',): RS + bytes.fromhex('1f02000000000100' '0161016200' '000000'),
    ('a.', 'b.'): RS + bytes.fromhex('1f03000000000100' '016100' '016200') + bytes(10),
}

#: Where the padding of each option of :data:`MESSAGES` starts, in octets from the message's start.
PADDING = {('a.b.',): 21, ('a.', 'b.'): 22}


class WiresharkTests(DeclaredShortTestCase):
    """Under ``wireshark``, the padding a message ends inside of is cut there, as tshark reads it."""

    def test_a_message_ending_inside_the_padding(self) -> None:
        for names, whole in MESSAGES.items():
            for declared in range(PADDING[names] + 1, len(whole)):
                with self.subTest(names=names, declared=declared):
                    packet = self.declared(whole, declared, 'wireshark', [])
                    self.reads_as_cut(packet, whole[:declared], 'wireshark')
                    self.assertEqual(packet.payload.info.__short_read__, ('data', declared - 4))
                    option, = packet.payload.info.options.values()
                    self.assertEqual(option.domain_names, names)

    def test_a_message_ending_ahead_of_the_padding_is_raw(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for names, whole in MESSAGES.items():
            for declared in range(9, PADDING[names] + 1):
                with self.subTest(names=names, declared=declared):
                    packet = self.declared(whole, declared, 'wireshark', [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.assertEqual(bytes(packet.payload).hex(), whole[:declared].hex())

    def test_a_capture_cut_inside_the_padding(self) -> None:
        # the capture, not the frame, ends the message: the built-in short read (#2880)
        for names, whole in MESSAGES.items():
            for cut in range(PADDING[names], len(whole)):
                part = whole[:cut]
                with self.subTest(names=names, cut=cut):
                    with mimic('wireshark'):
                        packet, messages = self.framed(part, len(whole))
                        self.assertEqual(messages, [])
                        option, = packet.payload.info.options.values()
                        self.assertEqual(option.domain_names, names)
                        self.rebuilds(packet.payload, part)
                        self.frame_rebuilds(packet, part, len(whole))
                    with mimic(None):
                        unset, _ = self.framed(part, len(whole))
                    self.assertEqual(packet.payload.info, unset.payload.info)

    def test_a_capture_cut_inside_a_name_is_raw(self) -> None:
        # get_dns_name throws where a name runs past the octets captured
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        whole = MESSAGES[('a.b.',)]
        for cut in range(17, PADDING[('a.b.',)]):
            with self.subTest(cut=cut), mimic('wireshark'):
                packet, messages = self.framed(whole[:cut], len(whole))
                self.assertEqual(messages, [])
                self.assertNotIsInstance(packet.payload, ICMPv6)


class OtherValuesTests(DeclaredShortTestCase):
    """The other values read a message ending inside the padding as #3516 and #3517 read it."""

    def test_unset_and_dpkt_keep_it_raw(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for names, whole in MESSAGES.items():
            for declared in range(PADDING[names] + 1, len(whole)):
                for value in (None, 'dpkt'):
                    with self.subTest(names=names, declared=declared, mimic=value):
                        packet = self.declared(whole, declared, value, [])
                        self.assertNotIsInstance(packet.payload, ICMPv6)

    def test_scapy_reads_it_as_cut(self) -> None:
        for names, whole in MESSAGES.items():
            for declared in range(PADDING[names] + 1, len(whole)):
                with self.subTest(names=names, declared=declared):
                    packet = self.declared(whole, declared, 'scapy', [])
                    option, = packet.payload.info.options.values()
                    self.assertEqual(option.domain_names, names)


if __name__ == '__main__':
    unittest.main()
