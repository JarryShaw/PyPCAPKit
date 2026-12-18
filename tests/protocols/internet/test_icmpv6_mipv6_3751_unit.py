# -*- coding: utf-8 -*-
"""The ICMPv6 Mobile IPv6 messages, types 144 to 147, read and made. C.f. #3751.

They are RFC 6275 sections 6.5 to 6.8's, the R flag of a Home Agent Address Discovery message
RFC 3963 section 7's. #2560's generator pins one message of each; this module checks each against
its layout, the rules of the ICMPv6 page's Mimic Mode rows under each ``PCAPKIT_MIMIC`` value, and
a message its frame declares, or a construction makes, short of its fixed part, read as #3516 reads
a Neighbor Discovery one. Where Scapy is installed, it reads them as ``scapy`` does, on the release
CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import io
import ipaddress
import re
import struct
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

#: 2001:db8::1, and a Prefix Information option, /64 with the L and A flags, its Prefix zero
#: past that length (RFC 4861 section 4.6.2).
ADDRESS, PREFIX = ipaddress.IPv6Address('2001:db8::1'), ipaddress.IPv6Address('2001:db8::')
PIO = bytes.fromhex('0304' '40' 'c0' '00000e10' '00000708' '00000000') + PREFIX.packed

#: Type -> the message, its checksum ``abcd``; the data model it reads into, and its fields.
MESSAGES = {
    144: (bytes.fromhex('9000abcd' '12348000'), 'HomeAgentAddressDiscoveryRequest',
          {'id': 0x1234, 'r_flag': True, 'reserved': 0, 'data': b''}),
    145: (bytes.fromhex('9100abcd' '12348000') + ADDRESS.packed, 'HomeAgentAddressDiscoveryReply',
          {'id': 0x1234, 'r_flag': True, 'reserved': 0, 'addresses': (ADDRESS,), 'data': b''}),
    146: (bytes.fromhex('9200abcd' '12340000'), 'MobilePrefixSolicitation', {'id': 0x1234, 'reserved': bytes(2)}),
    147: (bytes.fromhex('9300abcd' '1234c000') + PIO, 'MobilePrefixAdvertisement',
          {'id': 0x1234, 'm_flag': True, 'o_flag': True, 'reserved': 0}),
}

#: Type -> the keywords its maker builds the message of from.
FIELDS = {
    144: {'id': 0x1234, 'r_flag': True},
    145: {'id': 0x1234, 'r_flag': True, 'addresses': ['2001:db8::1']},
    146: {'id': 0x1234},
    147: {'id': 0x1234, 'm_flag': True, 'o_flag': True, 'options': [
        (3, {'prefix_length': 64, 'l_flag': True, 'a_flag': True, 'valid_lifetime': 3600,
             'preferred_lifetime': 1800, 'prefix': '2001:db8::'})]},
}

#: Type -> the Types of the options it reads.
OPTIONS = {146: [], 147: [3]}

#: The octets of each message's fixed part, its ICMPv6 header's included (RFC 6275 sections 6.5
#: to 6.8), and those Scapy 2.8.0's ``icmp6typesminhdrlen`` gives each.
FIXED = 8


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


class LayoutTests(DeclaredShortTestCase):
    """Each message reads into its RFC's fields, and builds from them byte-exactly."""

    def test_each_message_reads_as_its_rfc_lays_it_out(self) -> None:
        for kind, (whole, name, fields) in MESSAGES.items():
            with self.subTest(kind=kind), collect_protocol_warnings() as messages:
                layer = parse(whole)
                info = layer.info
                self.assertEqual((type(info).__name__, info.type, info.code), (name, kind, 0))
                self.assertEqual({key: info[key] for key in fields}, fields)
                if kind in OPTIONS:
                    self.assertEqual([int(code) for code in info.options], OPTIONS[kind])
                self.rebuilds(layer, whole)
            self.assertEqual(messages, [])

    def test_the_prefix_information_option_is_decoded(self) -> None:
        option = parse(MESSAGES[147][0]).info.options[3]
        self.assertEqual((option.prefix_length, option.l_flag, option.a_flag, option.valid_lifetime,
                          option.preferred_lifetime, option.prefix), (64, True, True, 3600, 1800, PREFIX))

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

    def test_octets_past_a_request_are_kept(self) -> None:
        # RFC 6275 section 6.5 lays out none; every engine ignores them too, so no rule reads them
        whole = MESSAGES[144][0] + b'\xde\xad'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                layer = parse(whole)
                self.assertEqual(layer.info.data, b'\xde\xad')
                self.rebuilds(layer, whole)
            self.assertEqual(messages, [])


#: A marker: the value refuses the message's parse and construction, and warns of its rebuild.
REFUSE = ['refused']

HAAD = 'ICMPv6: [TypeNo 145]'

#: Case -> the message, what a parse warns of unset, and what each value that differs does
#: with it: ``[]`` reads and builds it silently.
RULES = {
    # Wireshark throws at the address the message ends inside; Scapy keeps the octets as ``Raw``.
    'reply octets past the addresses': (MESSAGES[145][0] + bytes(8),
                                        [f'{HAAD} invalid format: 8 octet(s) past the whole Home Agent Addresses'],
                                        {'wireshark': REFUSE, 'scapy': []}),
}


class RuleTests(DeclaredShortTestCase):
    """The rules of the Mimic Mode rows, under each value."""

    def test_the_rules_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, strict, loose) in RULES.items():
            with mimic(None), collect_protocol_warnings():
                unset = parse(packet)
            for value in VALUES:
                expected = loose.get(value, strict)  # type: ignore[call-overload]
                refused = f'^{re.escape(strict[0])}$'
                with self.subTest(case=case, mimic=value), mimic(value):
                    if expected is REFUSE:
                        with collect_protocol_warnings() as messages, self.assertRaisesRegex(ProtocolError, refused):
                            parse(packet)
                        self.assertEqual(messages, [])
                        layer, expected = unset, strict
                    else:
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

    def test_a_reply_wireshark_refuses_is_raw_behind_ipv6(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = RULES['reply octets past the addresses'][0]
        with mimic('wireshark'):
            frame, messages = self.framed(packet, len(packet))
        self.assertEqual(messages, [])
        self.assertNotIsInstance(frame.payload, ICMPv6)
        self.assertEqual(bytes(frame.payload).hex(), packet.hex())

    def test_a_cut_is_not_checked(self) -> None:
        # a Reply the capture cuts inside its second address, behind IPv6
        whole = MESSAGES[145][0] + ADDRESS.packed
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                packet, messages = self.framed(whole[:-8], len(whole))
                self.assertEqual(messages, [])
                self.frame_rebuilds(packet, whole[:-8], len(whole))
                self.assertEqual(len(packet.payload.info.addresses), 1 if value == 'scapy' else 2)


#: Octets past a Solicitation's Reserved: an option, one of Length 0, and two that hold none.
TAILS = {'an option': PIO, 'an option of Length 0': bytes.fromhex('0100' '000000000000'), 'two octets': b'\xde\xad'}

#: The values whose engine reads none of them: ``dissect_icmpv6`` ends the message at the Reserved, and
#: Scapy 2.8.0's ``ICMPv6MPSol`` keeps them as ``Raw``.
ENGINES = ('wireshark', 'scapy')


class SolicitationTests(DeclaredShortTestCase):
    """The octets past a Solicitation's Reserved: its options, or its data where the engine reads none."""

    def test_they_are_data_under_wireshark_and_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for name, tail in TAILS.items():
            whole = MESSAGES[146][0] + tail
            for value in ENGINES:
                with self.subTest(octets=name, mimic=value), mimic(value), collect_protocol_warnings() as messages:
                    layer = parse(whole)
                    self.assertEqual((layer.info.options, layer.info.data), (None, tail))
                    self.rebuilds(layer, whole)
                    self.assertEqual(bytes(construct(layer)).hex(), whole.hex())
                    made = ICMPv6.from_fields(type=146, checksum=whole[2:4], body=whole[4:])
                    self.assertEqual((made.info.data, bytes(made).hex()), (tail, whole.hex()))
                self.assertEqual(messages, [])

    def test_they_are_options_as_unset_and_under_dpkt(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        whole = MESSAGES[146][0] + PIO
        for value in (None, 'dpkt'):
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                layer = parse(whole)
                self.assertEqual(([int(code) for code in layer.info.options], layer.info.data), ([3], None))
                self.rebuilds(layer, whole)
                with self.assertRaisesRegex(ProtocolError, 'Length declares no octet'):
                    parse(MESSAGES[146][0] + TAILS['an option of Length 0'])
            self.assertEqual(messages, [])

    def test_a_construction_takes_what_the_value_reads(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        whole = MESSAGES[146][0] + PIO
        given = {'options': FIELDS[147]['options'], 'data': PIO}
        for value in VALUES:
            kept, refused = ('data', 'options') if value in ENGINES else ('options', 'data')
            with self.subTest(mimic=value), mimic(value):
                with reported() as messages:
                    made = ICMPv6.from_fields(type=146, checksum=whole[2:4], body={'id': 0x1234, kept: given[kept]})
                self.assertEqual((bytes(made).hex(), messages), (whole.hex(), []))
                with reported(), self.assertRaisesRegex(ProtocolError, r'^ICMPv6: \[TypeNo 146\] invalid fields: '):
                    ICMPv6.from_fields(type=146, checksum=whole[2:4], body={'id': 0x1234, refused: given[refused]})

    def test_a_cut_past_the_reserved_is_data_as_held(self) -> None:
        # tshark 5.0.1 marks no such frame, as it reads none of those octets
        whole = MESSAGES[146][0] + PIO
        for value in ENGINES:
            for end in (9, 20, len(whole) - 1):
                with self.subTest(mimic=value, end=end):
                    with mimic(value):
                        packet, messages = self.framed(whole[:end], len(whole))
                        self.assertEqual((messages, packet.payload.info.data), ([], PIO[:end - FIXED]))
                        self.frame_rebuilds(packet, whole[:end], len(whole))
                    packet = self.declared(whole, end, value, [])
                    self.assertEqual(packet.payload.info.data, PIO[:end - FIXED])


def warning(kind: int, length: int) -> 'list[str]':
    """What ``wireshark`` reports of a message of ``kind`` its frame declares ``length`` octets."""
    message = f'ICMPv6: [TypeNo {kind}] ICMP length {length} is short of the {FIXED}-octet fixed part'
    return [f'logged: {message}', f'warned: {message}']


class DeclaredShortTests(DeclaredShortTestCase):
    """A message its frame declares short of its fixed part reads as #3516 reads an ND one."""

    def sweep(self) -> 'Any':
        """Each message, and each length short of its fixed part."""
        for kind, (whole, _, _) in MESSAGES.items():
            for declared in range(1, FIXED):
                yield kind, whole, declared

    def test_as_unset_and_under_dpkt(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole, declared in self.sweep():
            for value in (None, 'dpkt'):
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

    def test_under_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for kind, whole, declared in self.sweep():
            with self.subTest(kind=kind, declared=declared):
                # Scapy keeps a message so short as ``Raw``
                packet = self.declared(whole, declared, 'scapy', [])
                self.assertNotIsInstance(packet.payload, ICMPv6)
                self.assertEqual(bytes(packet.payload).hex(), whole[:declared].hex())

    def test_a_capture_cut_inside_a_mobile_ipv6_message_under_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, (whole, _, _) in MESSAGES.items():
            for cut in range(1, FIXED):
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    packet, messages = self.framed(whole[:cut], len(whole))
                    self.assertEqual(messages, [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.frame_rebuilds(packet, whole[:cut], len(whole))
                    with reported(), self.assertRaisesRegex(
                            ProtocolError, rf'message cut short: {cut} octet\(s\) hold no {FIXED}-octet fixed part'):
                        parse(whole[:cut])

    def test_a_construction_short_of_the_fixed_part_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, (whole, _, _) in MESSAGES.items():
            for length in range(4, FIXED):
                for value in VALUES:
                    expected = (rf'message cut short: {length} octet' if value == 'scapy' else
                                rf'ICMP length {length} is short of the {FIXED}-octet fixed part')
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

    def test_the_fixed_parts_are_the_rfcs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.const import MIPV6_FIXED_LENGTH

        self.assertEqual({int(kind): octets for kind, octets in MIPV6_FIXED_LENGTH.items()},
                         dict.fromkeys(MESSAGES, FIXED))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(DeclaredShortTestCase):
    """Scapy itself reads each message as ``scapy`` does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_it_reads_each_message_from_its_fixed_part(self) -> None:
        from scapy.layers.inet6 import icmp6typescls, icmp6typesminhdrlen

        from pcapkit.protocols.internet.icmpv6.const import MIPV6_FIXED_LENGTH

        self.assertEqual({kind: icmp6typesminhdrlen.get(kind) for kind in MESSAGES},
                         {int(kind): octets for kind, octets in MIPV6_FIXED_LENGTH.items()})
        self.assertEqual([kind for kind in MESSAGES if kind in icmp6typescls], list(MESSAGES))

    def test_each_frame(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptPrefixInfo
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import icmp6typescls
        from scapy.packet import Raw

        for kind, (whole, _, _) in MESSAGES.items():
            for declared in range(1, len(whole) + 1):
                with self.subTest(kind=kind, declared=declared), mimic('scapy'):
                    theirs = Scapy_IPv6(mld_ipv6(whole, declared)).payload
                    if declared < FIXED:
                        self.assertIsInstance(theirs, Raw)
                        with self.assertRaises(struct.error):
                            icmp6typescls[kind](whole[:declared])
                        continue
                    self.assertIs(type(theirs), icmp6typescls[kind])
        self.assertIsInstance(Scapy_IPv6(mld_ipv6(MESSAGES[147][0], len(MESSAGES[147][0]))).payload.payload,
                              ICMPv6NDOptPrefixInfo)

    def test_a_reply_with_octets_past_its_addresses(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Raw

        packet = RULES['reply octets past the addresses'][0]
        theirs = Scapy_IPv6(mld_ipv6(packet, len(packet))).payload
        with mimic('scapy'):
            ours = parse(packet).info
        self.assertEqual(theirs.addresses, [str(address) for address in ours.addresses])
        self.assertIsInstance(theirs.payload, Raw)
        self.assertEqual(theirs.payload.load, ours.data)

    def test_a_solicitations_octets_past_its_reserved_are_raw(self) -> None:
        from scapy.layers.inet6 import ICMPv6MPSol
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.packet import Raw

        for name, tail in TAILS.items():
            packet = MESSAGES[146][0] + tail
            with self.subTest(octets=name):
                theirs = Scapy_IPv6(mld_ipv6(packet, len(packet))).payload
                with mimic('scapy'):
                    ours = parse(packet).info
                self.assertIsInstance(theirs, ICMPv6MPSol)
                self.assertIsInstance(theirs.payload, Raw)
                self.assertEqual((theirs.payload.load, None), (ours.data, ours.options))


if __name__ == '__main__':
    unittest.main()
