# -*- coding: utf-8 -*-
"""The ICMPv6 Mobile IPv6, SEND and FMIPv6 messages, types 144 to 149 and 154, read and made. C.f. #3751.

Types 144 to 147 are Mobile IPv6's (RFC 6275 sections 6.5 to 6.8, their R flag RFC 3963 section 7's),
148 and 149 SEND's Certification Path messages (RFC 3971 sections 6.4.1 and 6.4.2), and 154 FMIPv6's
(RFC 5568 sections 6.1.1 and 6.1.2), its Subtype numbered by IANA's FMIPv6 Message Types. #2560's
generator pins one message of each; this module checks each against its layout, the rules of the
ICMPv6 page's Mimic Mode rows under each ``PCAPKIT_MIMIC`` value, and a message its frame declares,
or a construction makes, short of its fixed part, read as #3516 reads a Neighbor Discovery one. Where
Scapy is installed, it reads them as ``scapy`` does, on the release CI pins alone (#3404). Every
octet string is built here.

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

#: 2001:db8::1; a Prefix Information option, /64 with the L and A flags (RFC 4861 section
#: 4.6.2); and, undecoded, a Trust Anchor option naming ``ab`` and a Certificate option (RFC 3971
#: sections 6.4.3 and 6.4.4), and a Link-layer Address option (RFC 5568 section 6.4.3).
ADDRESS = ipaddress.IPv6Address('2001:db8::1')
PIO = bytes.fromhex('0304' '40' 'c0' '00000e10' '00000708' '00000000') + ADDRESS.packed
TA = bytes.fromhex('0f01' '0202') + b'ab' + bytes(2)
CERT = bytes.fromhex('1001' '0100' '30020500')
LLA = bytes.fromhex('1301' '01' '0011223344')

#: Type -> the message, its checksum ``abcd``; the data model it reads into, and its fields.
MESSAGES = {
    144: (bytes.fromhex('9000abcd' '12348000'), 'HomeAgentAddressDiscoveryRequest',
          {'id': 0x1234, 'r_flag': True, 'reserved': 0, 'data': b''}),
    145: (bytes.fromhex('9100abcd' '12348000') + ADDRESS.packed, 'HomeAgentAddressDiscoveryReply',
          {'id': 0x1234, 'r_flag': True, 'reserved': 0, 'addresses': (ADDRESS,), 'data': b''}),
    146: (bytes.fromhex('9200abcd' '12340000'), 'MobilePrefixSolicitation', {'id': 0x1234, 'reserved': bytes(2)}),
    147: (bytes.fromhex('9300abcd' '1234c000') + PIO, 'MobilePrefixAdvertisement',
          {'id': 0x1234, 'm_flag': True, 'o_flag': True, 'reserved': 0}),
    148: (bytes.fromhex('9400abcd' '1234ffff') + TA, 'CertificationPathSolicitation',
          {'id': 0x1234, 'component': 0xFFFF}),
    149: (bytes.fromhex('9500abcd' '1234' '0001' '0000' '0000') + CERT, 'CertificationPathAdvertisement',
          {'id': 0x1234, 'all_components': 1, 'component': 0, 'reserved': bytes(2)}),
    154: (bytes.fromhex('9a00abcd' '02' '00' '1234') + LLA, 'FMIPv6',
          {'subtype': 2, 'reserved': b'\x00', 'id': 0x1234, 'data': b''}),
}

#: Type -> the keywords its maker builds the message of from.
FIELDS = {
    144: {'id': 0x1234, 'r_flag': True},
    145: {'id': 0x1234, 'r_flag': True, 'addresses': ['2001:db8::1']},
    146: {'id': 0x1234},
    147: {'id': 0x1234, 'm_flag': True, 'o_flag': True, 'options': [
        (3, {'prefix_length': 64, 'l_flag': True, 'a_flag': True, 'valid_lifetime': 3600,
             'preferred_lifetime': 1800, 'prefix': '2001:db8::1'})]},
    148: {'id': 0x1234, 'component': 0xFFFF, 'options': [TA]},
    149: {'id': 0x1234, 'all_components': 1, 'options': [CERT]},
    154: {'id': 0x1234, 'options': [LLA]},
}

#: Type -> the Types of the options it reads, the Prefix Information option alone decoded.
OPTIONS = {146: [], 147: [3], 148: [15], 149: [16], 154: [19]}

#: The types Scapy 2.8.0 reads, as ``icmp6typescls`` names a class for them.
SCAPY_READS = (144, 145, 146, 147)


def fixed(kind: int, length: int) -> int:
    """The octets ahead of the options of a message of ``kind`` cut at ``length``: an FMIPv6
    message's 8 known only once its Subtype is (RFC 5568 section 6.1.1)."""
    if kind == 154:
        return 8 if length > 4 else 5
    return 12 if kind == 149 else 8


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
                if kind in OPTIONS:
                    self.assertEqual([int(code) for code in info.options], OPTIONS[kind])
                self.rebuilds(layer, whole)
            self.assertEqual(messages, [])

    def test_the_prefix_information_option_is_decoded(self) -> None:
        option = parse(MESSAGES[147][0]).info.options[3]
        self.assertEqual((option.prefix_length, option.l_flag, option.a_flag, option.valid_lifetime,
                          option.preferred_lifetime, option.prefix), (64, True, True, 3600, 1800, ADDRESS))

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


class FMIPv6SubtypeTests(DeclaredShortTestCase):
    """A Subtype RFC 5568 lays out no message for keeps its octets past it as ``data``."""

    def test_a_proxy_router_advertisement(self) -> None:
        from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType

        # Code 5, a Proxy Router Advertisement's (RFC 5568 section 6.1.2), is not a rule's
        whole = bytes.fromhex('9a05abcd' '03' '00' '1234') + LLA
        with collect_protocol_warnings() as messages:
            layer = parse(whole)
        self.assertEqual(messages, [])
        self.assertEqual((layer.info.code, layer.info.subtype, list(layer.info.options)),
                         (5, FMIPv6MessageType.PrRtAdv, [19]))
        self.rebuilds(layer, whole)

    def test_every_other_subtype_keeps_its_octets(self) -> None:
        for subtype in (0, 1, 4, 5, 6, 255):
            whole = bytes.fromhex('9a00abcd') + bytes([subtype]) + bytes.fromhex('c0001234') + LLA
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

        for body, message in (({'subtype': 4, 'id': 1}, 'subtype 4 lays out no Reserved, Identifier or options'),
                              ({'subtype': 5, 'options': []}, 'subtype 5 lays out no Reserved, Identifier or options'),
                              ({'subtype': 2, 'data': b'ab'}, 'subtype 2 lays out no octets past its options')):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, re.escape(message)):
                ICMPv6.from_fields(type=154, body=body)
        made = ICMPv6.from_fields(type=154, checksum=b'\xab\xcd', body={'subtype': 4, 'data': b'\xc0\x00'})
        self.assertEqual(bytes(made).hex(), '9a00abcd04c000')


#: A marker: the value refuses the message's parse and construction, and warns of its rebuild.
REFUSE = ['refused']

HAAD, CPS, CPA = 'ICMPv6: [TypeNo 145]', 'ICMPv6: [TypeNo 148]', 'ICMPv6: [TypeNo 149]'

#: Case -> the message, what a parse warns of unset, and what each value that differs does
#: with it: ``[]`` reads and builds it silently.
RULES = {
    # Wireshark throws at the address the message ends inside; Scapy keeps the octets as ``Raw``.
    'reply octets past the addresses': (MESSAGES[145][0] + bytes(8),
                                        [f'{HAAD} invalid format: 8 octet(s) past the whole Home Agent Addresses'],
                                        {'wireshark': REFUSE, 'scapy': []}),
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
        # a Reply the capture cuts inside its second address, and a Solicitation the capture cuts
        # inside its zero Identifier, behind IPv6 and on its own
        reply, solicitation = MESSAGES[145][0] + ADDRESS.packed, coded(148, 0, 0)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                for whole, cut in ((reply, -8), (solicitation, 5)):
                    packet, messages = self.framed(whole[:cut], len(whole))
                    self.assertEqual(messages, [])
                    self.frame_rebuilds(packet, whole[:cut], len(whole))
                self.assertEqual(len(self.framed(reply[:-8], len(reply))[0].payload.info.addresses),
                                 1 if value == 'scapy' else 2)
                with reported() as messages:
                    layer = parse(solicitation[:5])
                self.assertEqual(messages, [])
                self.rebuilds(layer, solicitation[:5])


def warning(kind: int, length: int) -> 'list[str]':
    """What ``wireshark`` reports of a message of ``kind`` its frame declares ``length`` octets."""
    message = f'ICMPv6: [TypeNo {kind}] ICMP length {length} is short of the {fixed(kind, length)}-octet fixed part'
    return [f'logged: {message}', f'warned: {message}']


class DeclaredShortTests(DeclaredShortTestCase):
    """A message its frame declares short of its fixed part reads as #3516 reads an ND one."""

    def sweep(self) -> 'Any':
        """Each message, and each length short of its fixed part."""
        for kind, (whole, _, _) in MESSAGES.items():
            for declared in range(1, fixed(kind, len(whole))):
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
                packet = self.declared(whole, declared, 'scapy', [])
                if declared < 4 or kind in SCAPY_READS:
                    # Scapy keeps a Mobile IPv6 message so short as ``Raw``, and reads no other
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.assertEqual(bytes(packet.payload).hex(), whole[:declared].hex())
                    continue
                self.reads_as_cut(packet, whole[:declared], 'scapy')

    def test_a_capture_cut_inside_a_mobile_ipv6_message_under_scapy(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in SCAPY_READS:
            whole = MESSAGES[kind][0]
            for cut in range(1, 8):
                with self.subTest(kind=kind, cut=cut), mimic('scapy'):
                    packet, messages = self.framed(whole[:cut], len(whole))
                    self.assertEqual(messages, [])
                    self.assertNotIsInstance(packet.payload, ICMPv6)
                    self.frame_rebuilds(packet, whole[:cut], len(whole))
                    with reported(), self.assertRaisesRegex(
                            ProtocolError, rf'message cut short: {cut} octet\(s\) hold no 8-octet fixed part'):
                        parse(whole[:cut])

    def test_a_construction_short_of_the_fixed_part_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, (whole, _, _) in MESSAGES.items():
            for length in range(4, fixed(kind, len(whole))):
                for value in VALUES:
                    expected = (rf'message cut short: {length} octet' if value == 'scapy' and kind in SCAPY_READS else
                                rf'ICMP length {length} is short of the {fixed(kind, length)}-octet fixed part')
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
        from pcapkit.protocols.internet.icmpv6.const import (FMIPV6_OPTIONS_OFFSET, MIPV6_FIXED_LENGTH,
                                                             SEND_OPTIONS_OFFSET)

        self.assertEqual({int(kind): octets for kind, octets in MIPV6_FIXED_LENGTH.items()},
                         {kind: 8 for kind in SCAPY_READS})
        self.assertEqual({int(kind): octets for kind, octets in SEND_OPTIONS_OFFSET.items()}, {148: 8, 149: 12})
        self.assertEqual({int(subtype): octets for subtype, octets in FMIPV6_OPTIONS_OFFSET.items()}, {2: 8, 3: 8})


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(DeclaredShortTestCase):
    """Scapy itself reads each message as ``scapy`` does."""

    def setUp(self) -> None:
        from scapy import VERSION

        super().setUp()
        skip_unless_pinned(self, 'scapy', VERSION)

    def test_it_reads_mobile_ipv6_alone(self) -> None:
        from scapy.layers.inet6 import icmp6typescls, icmp6typesminhdrlen

        from pcapkit.protocols.internet.icmpv6.const import MIPV6_FIXED_LENGTH

        self.assertEqual({kind: icmp6typesminhdrlen.get(kind) for kind in MESSAGES},
                         {**{int(kind): octets for kind, octets in MIPV6_FIXED_LENGTH.items()},
                          148: None, 149: None, 154: None})
        self.assertEqual([kind for kind in MESSAGES if kind in icmp6typescls], list(SCAPY_READS))

    def test_each_frame(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import ICMPv6NDOptPrefixInfo, icmp6typescls
        from scapy.packet import Raw

        for kind, (whole, _, _) in MESSAGES.items():
            for declared in range(1, len(whole) + 1):
                with self.subTest(kind=kind, declared=declared), mimic('scapy'):
                    theirs = Scapy_IPv6(mld_ipv6(whole, declared)).payload
                    if kind not in SCAPY_READS or declared < 8:
                        self.assertIsInstance(theirs, Raw)
                        if declared < 8 and kind in SCAPY_READS:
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

    def test_a_solicitations_options_are_raw(self) -> None:
        from scapy.layers.inet6 import IPv6 as Scapy_IPv6
        from scapy.layers.inet6 import ICMPv6MPSol
        from scapy.packet import Raw

        packet = MESSAGES[146][0] + PIO
        theirs = Scapy_IPv6(mld_ipv6(packet, len(packet))).payload
        self.assertIsInstance(theirs, ICMPv6MPSol)
        self.assertIsInstance(theirs.payload, Raw)
        self.assertEqual(theirs.payload.load, PIO)


if __name__ == '__main__':
    unittest.main()
