# -*- coding: utf-8 -*-
"""ICMPv6 reads and makes types 151 to 153 and 156. C.f. #3752.

RFC 4286 sections 3.2, 4.1 and 5.1 lay out the Multicast Router Advertisement,
Solicitation and Termination, the Advertisement's Code being its Advertisement
Interval; RFC 6743 section 2 the ILNPv6 Locator Update. A value rule warns on a
parse and a rebuild and is refused on a construction (#3234); under
``PCAPKIT_MIMIC`` it reads and builds silently where its engine does, as the Mimic
Mode table of the ICMPv6 page has it.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, HAS_SCAPY, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def advertisement(interval: int, data: bytes = b'') -> bytes:
    """A Multicast Router Advertisement: Query Interval 125, Robustness Variable 2 (RFC 4286 section 3.2)."""
    return bytes([151, interval, 0, 0]) + bytes.fromhex('007d' '0002') + data


def locator(value: int, preference: int = 10, lifetime: int = 3600) -> bytes:
    """A locator of an ILNPv6 Locator Update, with its Preference and Lifetime (RFC 6743 section 2)."""
    return value.to_bytes(8, 'big') + preference.to_bytes(2, 'big') + lifetime.to_bytes(2, 'big')


def update(count: int, *locators: bytes, operation: int = 1, reserved: bytes = b'\x00\x00') -> bytes:
    """An ILNPv6 Locator Update of Num of Locs ``count`` (RFC 6743 section 2)."""
    return bytes([156, 0, 0, 0, count, operation]) + reserved + b''.join(locators)


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


MRA, ILNP = 'ICMPv6: [TypeNo 151]', 'ICMPv6: [TypeNo 156]'

#: Case -> a message breaking a value rule, what a parse warns of unset, and the
#: values of ``PCAPKIT_MIMIC`` that read it silently, as their engines do.
RULES = {
    'interval 3': (advertisement(3), f'{MRA} invalid advertisement interval: 3 seconds, not 4 to 180',
                   ('wireshark', 'scapy')),
    'interval 181': (advertisement(181), f'{MRA} invalid advertisement interval: 181 seconds, not 4 to 180',
                     ('wireshark', 'scapy')),
    'no locator': (update(0), f'{ILNP} invalid num_locs: 0, no locator', ('wireshark',)),
}


class RuleTests(unittest.TestCase):
    """A value rule under each value of ``PCAPKIT_MIMIC``."""

    def test_each_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, message, silent) in RULES.items():
            for value in VALUES:
                expected = [] if value in silent else [message]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(message)}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))


class MulticastRouterDiscoveryTests(unittest.TestCase):
    """The Multicast Router Advertisement, Solicitation and Termination."""

    def test_an_advertisement_reads_its_interval_from_the_code(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import MulticastRouterAdvertisement
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for data in (b'', b'\xaa\xbb'):  # octets past the fixed format are ignored (RFC 4286 section 2)
            packet = advertisement(20, data)
            with self.subTest(data=data):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    info = layer.info
                    self.assertIsInstance(info, MulticastRouterAdvertisement)
                    self.assertEqual((info.code, info.interval, info.query_interval, info.robustness, info.data),
                                     (20, 20, 125, 2, data))
                    self.assertEqual((ICMPv6.from_data(info).data.hex(), construct(layer).data.hex()),
                                     (packet.hex(), packet.hex()))
                    made = ICMPv6.from_fields(type=151, code=20, body={'interval': 20, 'query_interval': 125,
                                                                       'robustness': 2, 'data': data})
                    self.assertEqual(made.data.hex(), packet.hex())
                self.assertEqual(messages, [])

    def test_an_interval_other_than_the_code_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"{MRA} invalid code: 20, not the advertisement")}'
                                                   ' interval 30$'):
            ICMPv6.from_fields(type=151, code=20, body={'interval': 30})
        self.assertEqual(ICMPv6.from_fields(type=151, code=30, body={}).data.hex(), '971e000000000000')

    def test_a_solicitation_and_a_termination_keep_their_reserved_code(self) -> None:
        # The Reserved field is ignored on reception (RFC 4286 sections 4.1.2 and 5.1.2), its bits set
        # warned of; a construction refuses them, which Wireshark builds silently (#3808).
        from pcapkit.protocols.internet.icmpv6.data import MulticastRouterDiscovery
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for packet, warned in ((bytes([152, 7, 0, 0]), ['ICMPv6: [TypeNo 152] invalid code: reserved bits 0x7, not 0']),
                               (bytes([153, 0, 0, 0, 0xcc, 0xdd]), [])):
            with self.subTest(type=packet[0]):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    info = layer.info
                    self.assertIsInstance(info, MulticastRouterDiscovery)
                    self.assertEqual((info.code, info.data), (packet[1], packet[4:]))
                    self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
                self.assertEqual(messages, warned * 2)
                with collect_protocol_warnings() as messages, mimic('wireshark' if warned else None):
                    self.assertEqual(construct(layer).data.hex(), packet.hex())
                    made = ICMPv6.from_fields(type=packet[0], code=packet[1], body={'data': packet[4:]})
                    self.assertEqual(made.data.hex(), packet.hex())
                self.assertEqual(messages, [])


class LocatorUpdateTests(unittest.TestCase):
    """The ILNPv6 Locator Update."""

    def test_a_locator_update_reads_its_locators(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import ILNPLocator
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = update(2, locator(0x20010DB800000001), locator(0x20010DB800000002, 20, 60),
                        operation=2, reserved=b'\xab\xcd')
        warned = [f'{ILNP} invalid reserved: reserved bits 0xabcd, not 0']
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
            info = layer.info
            self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
        self.assertEqual((info.num_locs, info.operation, info.reserved, info.locators, info.data, messages),
                         (2, 2, b'\xab\xcd', (ILNPLocator(locator=0x20010DB800000001, preference=10, lifetime=3600),
                                              ILNPLocator(locator=0x20010DB800000002, preference=20, lifetime=60)),
                          b'', warned * 2))
        # A construction refuses the Reserved set, which Wireshark builds silently (#3808).
        with mimic('wireshark'):
            self.assertEqual(construct(layer).data.hex(), packet.hex())
            made = ICMPv6.from_fields(type=156, code=0, body={'operation': 2, 'reserved': b'\xab\xcd', 'locators': [
                {'locator': 0x20010DB800000001, 'preference': 10, 'lifetime': 3600},
                info.locators[1],
            ]})
        self.assertEqual(made.data.hex(), packet.hex())

    def test_a_count_past_the_message_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        packet = update(3, locator(1), locator(2))
        message = f'{ILNP} invalid num_locs: 3 locator(s) run past the 24 octet(s) after the second word'
        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
            parse(packet)
        frame = ipv6(packet, len(packet))
        with collect_protocol_warnings() as messages:
            payload = IPv6(io.BytesIO(frame), len(frame)).payload
        self.assertEqual((type(payload), messages), (Raw, []))

    def test_a_maker_refuses_what_no_parse_reads_back(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for body, message in (
                ({'num_locs': 1, 'locators': [{'locator': 1}, {'locator': 2}]},
                 f'{ILNP} invalid num_locs: 1 for 2 locator(s)'),
                ({'num_locs': 2, 'locators': [{'locator': 1}]},
                 f'{ILNP} invalid num_locs: 2 locator(s) run past the 12 octet(s) after the second word'),
                ({'locators': [{'locator': 1 << 64}]}, f'ICMPv6: invalid locator: {1 << 64!r}'),
                ({'locators': [{'locator': 1}], 'reserved': b'\x00'},
                 "ICMPv6: invalid reserved octets: must be 2 octets, not b'\\x00'"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}'):
                ICMPv6.from_fields(type=156, code=0, body=body)
        # A count above the locators given is written as given, the octets of ``data`` holding the rest.
        made = ICMPv6.from_fields(type=156, code=0, body={'num_locs': 2, 'locators': [{'locator': 1}],
                                                          'data': locator(2)})
        self.assertEqual(made.data.hex(), update(2, locator(1, 0, 0), locator(2)).hex())


class CutTests(unittest.TestCase):
    """A message decodes its entries whole; cut short, it decodes none and rebuilds as captured."""

    def test_each_message_cut_behind_ipv6_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, packet, name in (('advertisement', advertisement(20), None),
                                   ('locator update', update(1, locator(1)), 'locators')):
            whole = ipv6(packet, len(packet))
            if name is not None:
                with self.subTest(case=case, cut=None):
                    self.assertTrue(IPv6(io.BytesIO(whole), len(whole)).payload.info.get(name))
            for cut in sorted({*range(4, 9), len(packet) - 1} - {len(packet)}):
                part = packet[:cut]
                frame = ipv6(part, len(packet))
                with self.subTest(case=case, cut=cut):
                    with collect_protocol_warnings() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertIsInstance(layer, ICMPv6)
                    self.assertEqual((rebuilt.data.hex(), messages), (part.hex(), []))
                    if name is not None:
                        self.assertFalse(layer.info.get(name))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """The rows of the ICMPv6 page that the installed Scapy backs."""

    def test_the_installed_scapy_reads_any_advertisement_interval(self) -> None:
        from scapy.layers.inet6 import ICMPv6MRD_Advertisement

        packet, _, _ = RULES['interval 3']
        self.assertEqual(ICMPv6MRD_Advertisement(packet).advinter, 3)
        with mimic('scapy'), collect_protocol_warnings() as messages:
            info = parse(packet).info
        self.assertEqual((info.interval, messages), (3, []))

    def test_the_installed_scapy_reads_no_locator_update(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        packet = update(1, locator(1))
        self.assertIsInstance(IPv6(ipv6(packet, len(packet))).payload, Raw)


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class DPKTTests(unittest.TestCase):
    """The ``dpkt`` rows of the ICMPv6 page: ``ICMP6`` reads none of these types."""

    def test_the_installed_dpkt_reads_none_of_these_types(self) -> None:
        from dpkt.icmp6 import ICMP6

        for packet in (advertisement(20), bytes([152, 0, 0, 0]), update(1, locator(1))):
            with self.subTest(type=packet[0]):
                self.assertEqual(ICMP6(packet).data, packet[4:])


if __name__ == '__main__':
    unittest.main()
