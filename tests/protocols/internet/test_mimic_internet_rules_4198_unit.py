# -*- coding: utf-8 -*-
"""The Internet-layer sites that picked their Mimic Mode verdict by hand, read through ``engine_verdict``. C.f. #4198.

ICMP's reserved-bit check reads each member's ``MIMIC_RULES``; ICMPv6's message cut
short, message its frame declares short, Use-Prefix Part, Node Information Qtype and
Code and MPL Code, and IPv6-Route's odd Hdr Ext Len a capture cuts, read their
``MIMIC_RULES``. Each site is pinned under each value of ``PCAPKIT_MIMIC``, unset
first, on a parse and, where it reports there, on a rebuild and a construction, as it
behaved while it picked the verdict itself. Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.internet.test_icmpv6_nd_declared_short_3516_unit import trailer

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An IPv4 header (protocol UDP) and the first eight octets of its payload, as an ICMPv4 error quotes it.
QUOTED = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')
ADDRESS = ipaddress.IPv6Address('2001:db8::1').packed

#: Case -> an ICMPv4 message setting a reserved bit, what a parse warns of unset, and the values reading it
#: silently: dpkt and Scapy a Source Quench's, Scapy alone a Router Solicitation's, and Wireshark and Scapy a
#: Parameter Problem's (``MIMIC_RULES``).
ICMPV4 = {
    'source quench': (bytes([4, 0, 0, 0, 0, 0, 0, 1]) + QUOTED,
                      'ICMPv4: [TypeNo 4] invalid unused: reserved bits 0x1, not 0', ('dpkt', 'scapy')),
    'router solicitation': (bytes([10, 0, 0, 0, 0, 0, 0, 1]),
                            'ICMPv4: [TypeNo 10] invalid reserved: reserved bits 0x1, not 0', ('scapy',)),
    'parameter problem': (bytes([12, 0, 0, 0, 0, 0, 0, 1]) + QUOTED,
                          'ICMPv4: [TypeNo 12] invalid unused: reserved bits 0x1, not 0', ('wireshark', 'scapy')),
}

#: As :data:`ICMPV4`, of ICMPv6: every engine a Destination Unreachable's, Wireshark and Scapy a Router
#: Solicitation's and an MLDv2 Query's unassigned Flags, no RFC zeroing the last, Wireshark alone an Extended
#: Echo Reply's, and none a Crypto-ID Parameters option's (RFC 8928 section 4.3).
ICMPV6 = {
    'destination unreachable': (bytes.fromhex('0100abcd' '00a1a2a3') + b'invoking packet',
                                'ICMPv6: [TypeNo 1] invalid unused: reserved bits 0xa1a2a3, not 0',
                                ('wireshark', 'dpkt', 'scapy')),
    'router solicitation': (bytes.fromhex('8500abcd' 'a1a2a3a4'),
                            'ICMPv6: [TypeNo 133] invalid reserved: reserved bits 0xa1a2a3a4, not 0',
                            ('wireshark', 'scapy')),
    'mldv2 query flags': (bytes.fromhex('8200abcd' '03e8' '0000') + bytes(16) + bytes.fromhex('d27d' '0000'),
                          'ICMPv6: [TypeNo 130] invalid flags: unassigned bits 0x5, not 0', ('wireshark', 'scapy')),
    'extended echo reply': (bytes.fromhex('a100abcd' '1234' '01' '3f'),
                            'ICMPv6: [TypeNo 161] invalid reserved: reserved bits 0x3, not 0', ('wireshark',)),
    'crypto-id parameters': (bytes.fromhex('8500abcd' '00000000' '2705' '0820010703') + bytes(range(1, 33)) + b'\x00',
                             'ICMPv6: [OptNo 39] invalid reserved1: reserved bits 0x1, not 0', ()),
}

#: The cases of bits no RFC has a sender zero, which a construction warns of and builds.
SPARE = ('mldv2 query flags',)

#: A Router Solicitation ahead of its options (RFC 4861 section 4.1).
SOLICITATION = bytes.fromhex('8500abcd' '00000000')
#: A Node Information Query of Qtype 3 and its Nonce, short of its Subject (RFC 4620 section 4).
QUERY = bytes([139, 0, 0xab, 0xcd, 0, 3, 0, 0]) + bytes(range(1, 9))
#: A Match-Prefix Part of OpLength 3, so with no Use-Prefix Part (RFC 2894 section 3.2.1.1).
MATCH = bytes([1, 3, 1, 32, 32, 64, 0, 0]) + ipaddress.IPv6Address('2001:db8::').packed
#: A Router Renumbering Command, two such Parts in its body (RFC 2894 section 3.1).
COMMAND = bytes([138, 0, 0xab, 0xcd]) + bytes.fromhex('00000007' '01' '40' '03e8') + bytes(4) + MATCH + MATCH[:2] + \
    b'\x02' + MATCH[3:]
#: An MPL Control Message of Code 1 holding one MPL Seed Info, of the IPv6 Source Address and one
#: buffered octet (RFC 7731 sections 6.2 and 6.3).
CONTROL = bytes([159, 1, 0xab, 0xcd, 7, 0b100, 0x80])
#: An IPv6-Route header of Routing Type 1 and Hdr Ext Len 1, the capture cutting it at six octets.
ROUTE = bytes([6, 1, 1, 0, 0, 0])


def outcome(call: 'Callable[..., Any]', *args: 'Any', **kwargs: 'Any') -> 'tuple[Optional[str], list[str]]':
    """What ``call(*args, **kwargs)`` refuses, if it does, and what it warns of."""
    from pcapkit.utilities.exceptions import ProtocolError

    refused = None  # type: Optional[str]
    with collect_protocol_warnings() as messages:
        try:
            call(*args, **kwargs)
        except ProtocolError as error:
            refused = str(error)
    return refused, messages


def icmpv6(packet: bytes) -> 'Any':
    """``packet`` parsed on its own as ICMPv6."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def framed(packet: bytes, declared: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``declared`` payload octets, then ``packet``."""
    return (bytes.fromhex('60000000') + declared.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + packet)


class ReservedTests(unittest.TestCase):
    """``ICMP._check_reserved`` reads each member's ``MIMIC_RULES``."""

    def check(self, cls: 'Any', cases: 'dict[str, tuple[bytes, str, tuple[str, ...]]]') -> None:
        for case, (packet, message, silent) in cases.items():
            for value in VALUES:
                expected = [] if value in silent else [message]
                with self.subTest(protocol=cls.__name__, case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = cls(io.BytesIO(packet), len(packet))
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        self.assertEqual(cls.from_data(layer.info).data.hex(), packet.hex())
                    self.assertEqual(messages, expected)
                    built = outcome(cls.from_fields, type=layer.info.type, code=layer.info.code,
                                    checksum=layer.info.checksum, body=layer.info)
                    self.assertEqual(built, (message, []) if expected and case not in SPARE else (None, expected))

    def test_icmpv4(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        self.check(ICMPv4, ICMPV4)

    def test_icmpv6(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.check(ICMPv6, ICMPV6)


class ICMPv6Tests(unittest.TestCase):
    """Each moved site of ``ICMPv6`` under each value, as its verdict had it."""

    def test_a_message_cut_inside_its_fixed_part_is_refused_under_scapy(self) -> None:
        refused = 'ICMPv6: [TypeNo 133] message cut short: 4 octet(s) hold no 8-octet fixed part'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(outcome(icmpv6, SOLICITATION[:4]), (refused if value == 'scapy' else None, []))

    def test_a_node_information_message_short_of_its_flags_is_refused_under_scapy(self) -> None:
        refused = 'ICMPv6: [TypeNo 139] message cut short: 6 octet(s) hold no Qtype and Flags'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(outcome(icmpv6, QUERY[:6]), (refused if value == 'scapy' else None, []))

    def test_a_message_made_short_of_its_fixed_part(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        refused = 'ICMPv6: [TypeNo 133] ICMP length 4 is short of the 8-octet fixed part'
        cut = 'ICMPv6: [TypeNo 133] message cut short: 4 octet(s) hold no 8-octet fixed part'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(outcome(ICMPv6.from_fields, type=133, checksum=b'\xab\xcd', body=b''),
                                 (cut if value == 'scapy' else refused, []))

    def test_a_message_its_frame_declares_short_is_flagged_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        frame = framed(SOLICITATION, 6)
        flagged = 'ICMPv6: [TypeNo 133] ICMP length 6 is short of the 8-octet fixed part'
        for value in VALUES:
            # the octets past the Payload Length are warned of under every value, after the message's (#4323)
            expected = ([flagged] if value == 'wireshark' else []) + [trailer(len(SOLICITATION) - 6)]
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    packet = IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual((isinstance(packet.payload, ICMPv6), messages), (value != 'scapy', expected))
                with collect_protocol_warnings() as messages:
                    self.assertEqual(IPv6.from_data(packet.info).data.hex(), frame.hex())
                self.assertEqual(messages, expected)

    def test_use_prefix_parts_ending_inside_one_are_refused_under_wireshark(self) -> None:
        refused = ('ICMPv6: [TypeNo 138] invalid Use-Prefix Part: the one at octet 24 runs past the 48 octet(s) '
                   'after the header')
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(outcome(icmpv6, COMMAND), (refused if value == 'wireshark' else None, []))
                if value != 'wireshark':
                    self.assertEqual(len(icmpv6(COMMAND).info.operations), 2)

    def test_a_qtype_and_a_code_scapy_does_not_dissect_are_refused_under_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for packet, refused in (
                (QUERY[:4] + b'\x00\x01' + QUERY[6:] + ADDRESS,
                 'ICMPv6: [TypeNo 139] Qtype 1 refused, as Scapy reads it'),
                (bytes([140, 3]) + QUERY[2:], 'ICMPv6: [TypeNo 140] Code 3 refused, as Scapy reads it'),
        ):
            with mimic(None), collect_protocol_warnings():
                info = icmpv6(packet).info
            for value in VALUES:
                scapy = value == 'scapy'
                with self.subTest(type=packet[0], mimic=value), mimic(value):
                    self.assertEqual(outcome(icmpv6, packet), (refused if scapy else None, []))
                    self.assertEqual(outcome(ICMPv6.from_data, info), (None, [refused] if scapy else []))
                    self.assertEqual(outcome(ICMPv6.from_fields, type=info.type, code=info.code, checksum=info.checksum,
                                             body=info), (refused if scapy else None, []))

    def test_an_mpl_code_but_0_is_flagged_under_wireshark(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        flagged = 'ICMPv6: [TypeNo 159] invalid code: 1, not 0, which Wireshark flags'
        for value in VALUES:
            wireshark = value == 'wireshark'
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = icmpv6(CONTROL)
                    rebuilt = ICMPv6.from_data(layer.info)
                    made = ICMPv6.from_fields(type=159, code=1, checksum=b'\xab\xcd', body=layer.info)
                # Wireshark decodes no MPL Seed Info past such a Code, and keeps them as data.
                self.assertEqual((len(layer.info.seeds), layer.info.data, messages),
                                 (0, CONTROL[4:], [flagged] * 3) if wireshark else (1, b'', []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (CONTROL.hex(), CONTROL.hex()))


class IPv6RouteTests(unittest.TestCase):
    """``IPv6_Route.read`` refuses an odd Hdr Ext Len a capture cuts short of eight octets under Scapy alone."""

    def test_an_odd_header_cut_short_of_eight_octets(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        refused = 'IPv6-Route: [TypeNo 1] invalid format: Hdr Ext Len 1 is odd'
        with mimic(None), collect_protocol_warnings():
            info = IPv6_Route(ROUTE).info
        for value in VALUES:
            scapy = value == 'scapy'
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(outcome(IPv6_Route, ROUTE), (refused if scapy else None, []))
                self.assertEqual(outcome(IPv6_Route.from_data, info), (None, [refused] if scapy else []))


if __name__ == '__main__':
    unittest.main()
