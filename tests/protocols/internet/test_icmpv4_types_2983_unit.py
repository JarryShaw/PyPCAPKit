# -*- coding: utf-8 -*-
"""The ICMPv4 message types past Echo and the three errors, read and made. C.f. #2983.

#2560's generator pins one message of each type to its specification. This module
covers what one message cannot: the Router Discovery rules of RFC 1256 sections 4.2
and 5.2 under each ``PCAPKIT_MIMIC`` value, as the Mimic Mode table of the ICMPv4 page
has them; the Next-Hop MTU of RFC 1191 section 4; the name cap of RFC 1035 section
2.3.4 in a Domain Name Reply; the structural refusals; and a version these layouts do
not know, read as not decoded and quietly.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPv4 header (protocol UDP) and the first eight octets of its payload.
QUOTED = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')
#: The router 10.0.0.254, and a Router Advertisement header: Num Addrs, Addr Entry Size and
#: a Lifetime of 1800 seconds (RFC 1256 section 3).
ROUTER = bytes([10, 0, 0, 254])


def advertisement(code: int = 0, count: int = 1, size: int = 2, entries: bytes = ROUTER + bytes(4)) -> bytes:
    """A Router Advertisement of ``code``, zero checksum, ``count`` entries of ``size`` words."""
    return bytes([9, code, 0, 0, count, size]) + (1800).to_bytes(2, 'big') + entries


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


RA, RS = 'ICMPv4: [TypeNo 9]', 'ICMPv4: [TypeNo 10]'

#: Case -> the message, what a parse warns of unset, and what it warns of under each
#: value that differs.
RULES = {
    'advertisement code': (advertisement(code=5), [f'{RA} invalid code: 5, not 0 or 16'],
                           {'wireshark': [], 'dpkt': [], 'scapy': []}),
    # dpkt and Scapy read no field of a Router Advertisement.
    'no address': (advertisement(count=0, entries=b''), [f'{RA} invalid number of addresses: 0'], {'wireshark': []}),
    'entry size': (advertisement(size=1, entries=ROUTER), [f'{RA} invalid address entry size: 1, short of 2 words'],
                   {'wireshark': []}),
    # Wireshark flags a nonzero code.
    'solicitation code': (bytes([10, 1, 0, 0]) + bytes(4), [f'{RS} invalid code: 1, not 0'],
                          {'dpkt': [], 'scapy': []}),
}


class ICMPv4TypeTests(unittest.TestCase):
    """The rules and refusals of the types RFC 792's three errors and Echo leave."""

    def test_router_discovery_rules_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, strict, loose) in RULES.items():
            for value in VALUES:
                expected = loose.get(value, strict)  # type: ignore[call-overload]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(expected[0])}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_router_advertisement_entries(self) -> None:
        import ipaddress

        from pcapkit.protocols.internet.icmpv4.data import RouterAddress

        router = ipaddress.IPv4Address('10.0.0.254')
        for case, packet, entries, data in (
                # A Preference Level is a signed two's complement value (RFC 1256 section 3).
                ('two', advertisement(count=2, entries=ROUTER + bytes(4) + ROUTER + b'\xff' * 4),
                 (RouterAddress(address=router, preference=0, data=b''),
                  RouterAddress(address=router, preference=-1, data=b'')), b''),
                # A larger entry keeps its other words.
                ('three words', advertisement(size=3, entries=ROUTER + bytes(4) + b'abcd'),
                 (RouterAddress(address=router, preference=0, data=b'abcd'),), b''),
                # Code 16 is a Mobility Agent's (RFC 5944 section 2.1); the rest is kept.
                ('code 16', advertisement(code=16) + b'\x10\x00', (RouterAddress(address=router, preference=0,
                                                                                 data=b''),), b'\x10\x00'),
                # At an entry size short of two words, the entries are not decoded.
                ('one word', advertisement(size=1, entries=ROUTER), (), ROUTER),
        ):
            with self.subTest(case=case), collect_protocol_warnings():
                info = parse(packet).info
            self.assertEqual((info.lifetime, info.entries, info.data), (1800, entries, data))

    def test_entries_past_the_message_are_refused(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        packet = advertisement(count=2)
        with self.assertRaisesRegex(ProtocolError, re.escape(f'{RA} invalid format: 2 entries of 2 words, past the 8 '
                                                             'octet(s) left')):
            parse(packet)
        # Behind IPv4, a handled refusal: the message is kept as its octets, quietly.
        frame = (bytes.fromhex('4500') + (20 + len(packet)).to_bytes(2, 'big') + bytes.fromhex('000100004001')
                 + bytes(2) + bytes([10, 0, 0, 1, 10, 0, 0, 2]) + packet)
        with collect_protocol_warnings() as messages:
            outer = IPv4(io.BytesIO(frame), len(frame))
        self.assertEqual((type(outer.payload).__name__, outer.payload.data, messages), ('Raw', packet, []))

    def test_router_advertisement_entries_a_construction_refuses(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        entry = {'address': '10.0.0.254'}
        for case, body, message in (
                ('a count', {'num_addrs': 2, 'entries': [entry]}, 'invalid number of addresses: 2, for 1 entries'),
                ('an entry size', {'entry_size': 3, 'entries': [entry]},
                 'invalid address entry size: 3, for entries of 2 words'),
                ('an entry', {'entries': [5]}, 'invalid router address entry: 5'),
                ('octets not whole words', {'entries': [dict(entry, data=b'ab')]},
                 'invalid router address entry: 2 octet(s) after the preference level, not whole words'),
                ('an address', {'entries': [{'address': 'nowhere'}]}, "invalid router address: 'nowhere'"),
                # RFC 1256 section 3: one Addr Entry Size for every entry.
                ('two entry sizes', {'entries': [entry, dict(entry, data=b'abcd')]},
                 'invalid router address entries: of 2 sizes, which one entry size cannot give'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"{RA} {message}")}$'):
                ICMPv4.from_fields(type=9, code=0, body=body)

    def test_discovery_extensions(self) -> None:
        from pcapkit.protocols.internet.icmpv4.data import DiscoveryExtension
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # draft-simpson-ipv6-discov-formats-02 sections 2.1 and 2.8: a Single Pad, which has no length,
        # then a Maximum-Receive-Unit of 1500 octets.
        packet = bytes([33, 0, 0, 0]) + bytes(4) + bytes.fromhex('00' '0e02' '05dc')
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
        self.assertEqual((layer.info.extensions, messages),
                         ((DiscoveryExtension(type=0, length=None, data=b''),
                           DiscoveryExtension(type=14, length=2, data=b'\x05\xdc')), []))
        self.assertEqual((ICMPv4.from_data(layer.info).data.hex(), construct(layer).data.hex()),
                         (packet.hex(), packet.hex()))
        made = ICMPv4.from_fields(type=33, code=0, checksum=b'\x00\x00',
                                  body={'extensions': [{'type': 0}, {'type': 14, 'data': b'\x05\xdc'}]})
        self.assertEqual(made.data.hex(), packet.hex())

        message = 'ICMPv4: [TypeNo 33] invalid format: extension 14 past the 4 octet(s) left'
        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
            parse(packet[:8] + bytes.fromhex('0e05' '05dc'))
        for case, item, message in (
                ('an extension', 5, 'invalid extension: 5'),
                ('a padded Single Pad', {'type': 0, 'data': b'\x00'},
                 'invalid Single Pad: a length or data given, which it has neither of'),
                ('a length', {'type': 14, 'length': 3, 'data': b'\x05\xdc'},
                 'invalid extension length: 3, for 2 octet(s) of data'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv4: [TypeNo 33] {message}")}$'):
                ICMPv4.from_fields(type=33, code=0, body={'extensions': [item]})

    def test_an_algorithm_list_past_the_message_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        # draft-ietf-ipsec-skip-adp-00 section 1: a Kij count of 3, and one octet after it.
        packet = bytes([39, 0, 0, 0, 0x10, 6, 0, 22, 3, 1])
        message = 'ICMPv4: [TypeNo 39] invalid format: Kij algorithm list past the 2 octet(s) left'
        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
            parse(packet)

    def test_domain_names_a_construction_takes(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 1788 section 1.3: each name a sequence of labels, the root's ending it.
        name = b'\x07example\x03com\x00'
        for case, item in (
                ('labels', {'labels': [b'example', b'com']}),
                ('a name', {'name': 'example.com'}),
                ('a name and its labels', {'name': 'example.com', 'labels': [b'example', b'com']}),
                ('text', 'example.com'),
        ):
            with self.subTest(case=case):
                made = ICMPv4.from_fields(type=38, code=0, body={'ttl': 3600, 'names': [item]})
                self.assertEqual(made.data[12:].hex(), name.hex())
        for case, item, message in (
                ('a name not its labels', {'name': 'example.org', 'labels': [b'example', b'com']},
                 "invalid domain name: 'example.org' is not its labels"),
                ('a name', 5, 'invalid domain name: 5'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"ICMPv4: [TypeNo 38] {message}")}$'):
                ICMPv4.from_fields(type=38, code=0, body={'names': [item]})

    def test_a_cut_capture_keeps_the_body_as_its_octets(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.contextvars import frame_length

        mobility = bytes([41, 0, 0, 0, 0, 0, 0, 0]) + bytes.fromhex('8a01' '2800' '00000001')
        request = bytes([42, 0, 0, 0, 0x12, 0x34, 1, 1]) + bytes.fromhex('2000' '0000' '0008' '0301') + b'eth0'
        reply = bytes([38, 0, 0, 0, 0x12, 0x34, 0, 1, 0, 0, 0x0e, 0x10]) + b'\x07example\x03com\x00'
        for case, packet, field, empty, offset in (
                ('Experimental Mobility', mobility, 'body', None, 8),
                ('Extended Echo Request', request, 'extension', None, 8),
                ('Where-Are-You', bytes([33, 0, 0, 0]) + bytes(4) + bytes.fromhex('0e02' '05dc'), 'extensions', (), 8),
                ('Domain Name Reply', reply, 'names', (), 12),
                ('SKIP', bytes([39, 0, 0, 0, 0x10, 6, 0, 22, 1, 1, 1, 1, 1, 1, 0, 0]), 'kij', None, 8),
        ):
            # The frame holds ten octets more than its capture.
            token = frame_length.set((len(packet), len(packet) + 10))
            try:
                with collect_protocol_warnings() as messages:
                    info = parse(packet).info
                    rebuilt = ICMPv4.from_data(info)
            finally:
                frame_length.reset(token)
            with self.subTest(case=case):
                self.assertEqual((getattr(info, field), info.data, messages), (empty, packet[offset:], []))
                self.assertEqual(rebuilt.data.hex(), packet.hex())

    def test_the_next_hop_mtu(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 1191 section 4: code 4 carries the Next-Hop MTU in the last two octets, which another code
        # leaves unused, and a sender zeroes (RFC 792, #3886).
        unused = 'ICMPv4: [TypeNo 3] invalid unused_2: reserved bits 0x5dc, not 0'
        for code, mtu, octets, expected in ((4, 1500, None, []), (1, None, b'\x05\xdc', [unused])):
            packet = bytes([3, code, 0, 0, 0, 0, 0x05, 0xdc]) + QUOTED
            with self.subTest(code=code), collect_protocol_warnings() as messages:
                layer = parse(packet)
            self.assertEqual((layer.info.next_hop_mtu, layer.info.unused_2, messages), (mtu, octets, expected))
            if expected:
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(unused)}$'):
                    construct(layer)
            else:
                self.assertEqual(construct(layer).data.hex(), packet.hex())
        made = ICMPv4.from_fields(type=3, code=4, checksum=b'\x00\x00', body={'next_hop_mtu': 576, 'data': QUOTED})
        self.assertEqual(made.data[4:8].hex(), '00000240')
        message = 'both a next-hop MTU and unused octets given for the last two octets of the second word'
        with self.assertRaisesRegex(ProtocolError, re.escape(f'ICMPv4: [TypeNo 3] {message}')):
            ICMPv4.from_fields(type=3, code=4, body={'next_hop_mtu': 576, 'unused_2': b'\x00\x00'})

    def test_a_domain_name_over_255_octets(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # RFC 1788 section 3 and RFC 1035 section 2.3.4: four 63-octet labels, 257 octets.
        name = (b'\x3f' + b'a' * 63) * 4 + b'\x00'
        packet = bytes([38, 0, 0, 0, 0x12, 0x34, 0, 1]) + (3600).to_bytes(4, 'big') + name
        message = 'ICMPv4: [TypeNo 38] invalid domain name: 257 octets, over 255'
        # No engine reads the message, so every value is as unset.
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((len(layer.info.names), messages), (1, [message]))
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv4.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
                with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    construct(layer)

    def test_items_and_the_octets_in_their_place_are_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for kind, body, message in (
                (38, {'names': ['example.com'], 'data': b'\x00'}, 'both names and the octets in their place given'),
                (33, {'extensions': [{'type': 14, 'data': b'\x05\xdc'}], 'data': b'\x00'},
                 'both extensions and the octets in their place given'),
                (42, {'extension': {'objects': [{'class_num': 3, 'name': 'eth0'}]}, 'data': b'\x00'},
                 'both an extension structure and the octets in its place given'),
                (39, {'kij': [1], 'crypt': None, 'mac': [1]},
                 'invalid algorithm lists: some given and some not, which the counts before each cannot give'),
        ):
            with self.subTest(type=kind), self.assertRaisesRegex(ProtocolError,
                                                                re.escape(f'ICMPv4: [TypeNo {kind}] {message}')):
                ICMPv4.from_fields(type=kind, code=0, body=body)

    def test_a_version_these_layouts_do_not_know_is_not_decoded(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption, UnknownCXTPMessage

        for case, packet, check in (
                # draft-ietf-ipsec-skip-adp-00 section 1: version 1 alone is laid out.
                ('SKIP', bytes([39, 0, 0, 0, 0x20, 6, 0, 22, 1, 1, 0, 0]),
                 lambda info: (info.version, info.kij, info.data) == (2, None, b'\x01\x01\x00\x00')),
                # RFC 4066 section 5.1.2.1: a CARD Request option of version 2.
                ('CARD', bytes([41, 0, 0, 0, 0, 0, 0, 0, 0x8a, 1, 0x48, 0, 0, 0, 0, 1]),
                 lambda info: isinstance(info.body.options[0], UnknownCARDOption)),
                # RFC 4066 section 5.1.2.2: a CARD Reply option of version 2.
                ('CARD Reply', bytes([41, 0, 0, 0, 0, 0, 0, 0, 0x8b, 1, 0x44, 0, 0, 0, 0, 1]),
                 lambda info: isinstance(info.body.options[0], UnknownCARDOption)),
                # RFC 4067 section 2.5: a CXTP message of version 2.
                ('CXTP', bytes([41, 0, 0, 0, 1, 0, 0, 0, 0x41, 0, 0, 8, 1, 2, 3, 4]),
                 lambda info: isinstance(info.body, UnknownCXTPMessage) and info.body.data == b'\x01\x02\x03\x04'),
                # IANA's registry leaves subtype 10 unassigned.
                ('subtype 10', bytes([41, 0, 0, 0, 10, 0, 0, 0, 1, 2, 3, 4]),
                 lambda info: (info.subtype, info.body, info.data) == (10, None, b'\x01\x02\x03\x04')),
        ):
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertTrue(check(layer.info))
                    self.assertEqual((construct(layer).data.hex(), messages), (packet.hex(), []))


if __name__ == '__main__':
    unittest.main()
