# -*- coding: utf-8 -*-
"""Each NTP and MQTT Mimic Mode verdict, under every engine and unset (#4198).

The NTP family's sites read the family's table, and the sites MQTT's members share
read the table of the member reading. Each table accepts where its released accept
set names the engine, which reads and builds the value silently; elsewhere the value
is as unset, warned of on a parse and a rebuild and refused on a construction.

"""
from __future__ import annotations

import importlib
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: An NTPv4 server message at stratum 2.
SERVER = bytes.fromhex('24020aec' '00000100' '00000200' '0a000001'
                       'e7a1b2c000000000' 'e7a1b2c380000000' 'e7a1b2c380001000' 'e7a1b2c380002000')

#: A MAC of Key Identifier 1 and an MD5 digest.
MAC = bytes.fromhex('00000001') + bytes(16)

#: An NTPv2 Read Variables control message carrying five octets of data.
CONTROL = bytes.fromhex('16020001' '00000000' '00000005') + b'hello'


def load(package: str, name: str) -> Any:
    """The protocol class ``name`` of :mod:`pcapkit.protocols.application` ``package``."""
    return getattr(importlib.import_module(f'pcapkit.protocols.application.{package}.protocol'), name)


class TableTests(unittest.TestCase):
    """Each table gives its accept set's verdicts, and each MQTT member reads its own."""

    def test_each_table_follows_its_accept_set(self) -> None:
        from pcapkit.utilities.conformance import engine_verdict

        for package, table, accept in (('ntp', 'MIMIC_RULES', 'NTP_MIMIC_ACCEPT'),
                                       ('mqttv311', 'MIMIC_RULES', 'MQTTV311_MIMIC_ACCEPT'),
                                       ('mqttv5', 'MIMIC_RULES', 'MQTTV5_MIMIC_ACCEPT')):
            const = importlib.import_module(f'pcapkit.protocols.application.{package}.const')
            sites = getattr(const, accept)
            rules = importlib.import_module(f'pcapkit.protocols.application.{package}.mimic')
            self.assertEqual({rule.site for rule in getattr(rules, table)},
                             {site for site, engines in sites.items() if engines})
            for site, engines in sites.items():
                for value in ENGINES:
                    with self.subTest(table=table, site=site, mimic=value), mimic(value):
                        self.assertEqual(engine_verdict(getattr(rules, table)[site]),
                                         'accept' if value in engines else None)

    def test_each_mqtt_member_reads_its_own_table(self) -> None:
        from pcapkit.protocols.application.mqttv5.mimic import MIMIC_RULES as MQTTV5_RULES
        from pcapkit.protocols.application.mqttv311.mimic import MIMIC_RULES as MQTTV311_RULES

        self.assertIs(load('mqttv311', 'MQTTv311')._mimic, MQTTV311_RULES)
        self.assertIs(load('mqttv5', 'MQTTv5')._mimic, MQTTV5_RULES)


class VerdictTests(unittest.TestCase):
    """A message breaking a rule at each site, read and built under each engine."""

    def assertVerdicts(self, cls: Any, raw: bytes, warned: str, accepting: tuple[str, ...],  # pylint: disable=invalid-name
                       engines: tuple[str | None, ...] = ENGINES) -> None:
        """Pin ``cls``'s verdict on ``raw`` under each of ``engines``."""
        from pcapkit.utilities.exceptions import ProtocolError

        for value in engines:
            accepted = value in accepting
            with self.subTest(protocol=cls.__name__, message=warned, mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = cls(raw)
                self.assertEqual((layer.data, caught), (raw, [] if accepted else [warned]))
                with collect_protocol_warnings() as caught:
                    self.assertEqual(cls.from_data(layer.info).data, raw)
                self.assertEqual(caught, [] if accepted else [warned])
                fields = cls._make_data(layer.info)  # pylint: disable=protected-access
                if accepted:
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(cls.from_fields(**fields).data, raw)
                    self.assertEqual(caught, [])
                else:
                    with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                        cls.from_fields(**fields)

    def test_ntp_message(self) -> None:
        cls = load('ntp_message', 'NTPMessage')
        every = ('wireshark', 'dpkt', 'scapy')
        self.assertVerdicts(cls, bytes([0x20]) + SERVER[1:], 'NTPv4: invalid mode: 0, which is reserved', every)
        self.assertVerdicts(cls, bytes([0x24, 1]) + SERVER[2:12] + b'\x00GPS' + SERVER[16:],
                            r"NTPv4: invalid reference identifier: b'\x00GPS', not zero-padded ASCII", every)
        self.assertVerdicts(cls, SERVER + bytes.fromhex('01040012') + bytes(14) + MAC,
                            'NTPv4: invalid extension field length: 18, not a multiple of 4', ('scapy',))
        # NOTE: Wireshark reads the short extension field into the MAC, so it has no site there.
        self.assertVerdicts(cls, SERVER + bytes.fromhex('0104000c') + bytes(8) + MAC,
                            'NTPv4: invalid extension field length: 12, short of 16 octets', ('scapy',),
                            (None, 'dpkt', 'scapy'))

    def test_ntp_control(self) -> None:
        cls = load('ntp_control', 'NTPControl')
        both = ('wireshark', 'scapy')
        for raw, warned in (
                (bytes([0xd6]) + CONTROL[1:], 'NTP Control Message: invalid leap indicator: 3, not 0 in a control '
                                              'message'),
                (CONTROL[:1] + b'\x00' + CONTROL[2:], 'NTP Control Message: invalid opcode: 0, which is reserved'),
                (CONTROL[:10] + (472).to_bytes(2, 'big') + bytes(472),
                 'NTP Control Message: invalid count: 472, more than 468 octets'),
                (CONTROL + b'\x00\x01\x00', r"NTP Control Message: invalid padding: b'\x00\x01\x00', not zeros")):
            self.assertVerdicts(cls, raw, warned, both)

    def test_mqttv311(self) -> None:
        cls = load('mqttv311', 'MQTTv311')
        for raw, warned, accepting in (
                ('60020001', 'MQTT v3.1.1: invalid PUBREL flags: 0000, not 0010', ('wireshark', 'scapy')),
                ('30020000', 'MQTT v3.1.1: invalid Topic Name: empty', ('scapy',)),
                ('36050001610001', 'MQTT v3.1.1: invalid PUBLISH QoS: 3, reserved', ('wireshark',)),
                ('c08000', 'MQTT v3.1.1: invalid Remaining Length: 2 octets for 0, not the fewest',
                 ('wireshark', 'scapy'))):
            self.assertVerdicts(cls, bytes.fromhex(raw), warned, accepting)

    def test_mqttv5(self) -> None:
        cls = load('mqttv5', 'MQTTv5')
        for raw, warned, accepting in (
                ('e00400020101', 'MQTT v5.0: invalid DISCONNECT property: Payload_Format_Indicator', ('wireshark',)),
                ('3003000000', 'MQTT v5.0: invalid Topic Name: empty', ()),
                ('3606000161000100', 'MQTT v5.0: invalid PUBLISH QoS: 3, reserved', ('wireshark',)),
                ('e08000', 'MQTT v5.0: invalid Remaining Length: 2 octets for 0, not the fewest', ('wireshark',)),
                ('e00700059f00000178', 'MQTT v5.0: invalid Property Identifier: 2 octets for 31, not the fewest', ())):
            self.assertVerdicts(cls, bytes.fromhex(raw), warned, accepting)


if __name__ == '__main__':
    unittest.main()
