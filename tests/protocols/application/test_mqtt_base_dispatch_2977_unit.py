# -*- coding: utf-8 -*-
"""The MQTT family base dispatches on both paths. C.f. #2977.

A versioned family's base never yields an instance of itself: parsing octets
through :class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`, constructing
it from fields, and its ``from_data`` all give the member the version names. The
``version`` field names it from fields, and is the only thing that does. Octets
name it in a CONNECT packet's Protocol Level (MQTT 3.1.1 and MQTT 5.0, section
3.1.2.2), and in the few packets whose layout only one version has; any other
packet takes the version an
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext` names, and is
refused without one. ``4`` is ``MQTTv311`` and ``5`` is ``MQTTv5``; MQTT 3.1's
Level 3 has no member.

The checks are :mod:`tests.protocols._versioned_base`'s; this module holds the
family's tables. Every case builds its own octets in memory and reads no capture.

"""

import unittest

from tests.protocols._versioned_base import FromDataByVersion, OctetsCarryTheVersion


def connect(level: 'int') -> 'bytes':
    """A CONNECT packet of Protocol Level ``level``, with Clean Session and an
    empty Client Identifier, and no properties at Level 5."""
    body = bytes.fromhex('00044d515454') + bytes([level]) + bytes.fromhex('02003c') + (b'\x00' if level == 5 else b'')
    body += b'\x00\x00'
    return bytes([0x10, len(body)]) + body


#: A PUBLISH at QoS 0 with no properties, which either version lays out alike.
PUBLISH = bytes.fromhex('3004' '000161' '00')


class MQTTBaseDispatchTests(OctetsCarryTheVersion, FromDataByVersion, unittest.TestCase):
    """``MQTT(...)`` and ``MQTT.from_data`` give the member, never the base."""

    BASE = 'pcapkit.protocols.application.mqtt.protocol:MQTT'
    MEMBERS = {4: 'pcapkit.protocols.application.mqttv311.protocol:MQTTv311',
               5: 'pcapkit.protocols.application.mqttv5.protocol:MQTTv5'}
    OCTETS = {
        'CONNECT, Level 4': (connect(4), 4),
        'CONNACK of 2 octets': (bytes.fromhex('20020000'), 4),
        'UNSUBACK of 2 octets': (bytes.fromhex('b0020001'), 4),
        'CONNECT, Level 5': (connect(5), 5),
        'AUTH': (bytes.fromhex('f000'), 5),
        'CONNACK of 3 octets': (bytes.fromhex('2003000000'), 5),
        'UNSUBACK of 4 octets': (bytes.fromhex('b00400010000'), 5),
        'PUBACK with a Reason Code': (bytes.fromhex('4003000110'), 5),
        'DISCONNECT with a Reason Code': (bytes.fromhex('e00104'), 5),
    }
    BAD_VERSIONS = (3, 6, True, '4', 4.0)
    CUSTOM = (4, 'pcapkit.protocols.application.mqtt.schema:MQTT',
              'pcapkit.protocols.application.mqttv311.data:MQTTv311', {'type': 12})
    NO_MEMBER = {level: connect(level) for level in (0, 3, 6)}
    SHORT = (b'\x30', 'no fixed header in a packet shorter than 2 octets')
    CROSSED = {
        'Level 5 as 4': (connect(5), 4, '^MQTT v3\\.1\\.1: invalid Protocol Level: 5$'),
        'Level 4 as 5': (connect(4), 5, '^MQTT v5\\.0: invalid Protocol Version: 4$'),
    }

    def fields(self, version: 'int') -> 'dict[str, object]':
        """A PINGREQ, which takes no other field."""
        return {'type': 12}

    def cases_from_fields(self) -> 'dict[str, tuple[dict[str, object], int, object]]':
        return {
            'CONNECT, Level 4': ({'type': 1}, 4, connect(4)[:9] + b'\x02\x00\x00\x00\x00'),
            'CONNACK, Level 4': ({'type': 2}, 4, bytes.fromhex('20020000')),
            'CONNECT, Level 5': ({'type': 1}, 5, connect(5)[:9] + b'\x02\x00\x00\x00\x00\x00'),
            'AUTH': ({'type': 15}, 5, b'\xf0\x00'),
        }

    def versionless_fields(self) -> 'dict[str, dict[str, object]]':
        """Even fields only one member takes, or a packet only one defines."""
        return {'no fields': {}, 'AUTH': {'type': 15}, 'properties': {'type': 2, 'properties': ()},
                'return_code': {'type': 2, 'return_code': 0}}

    def foreign_fields(self) -> 'dict[int, dict[str, object]]':
        return {4: {'properties': ()}, 5: {'return_code': 0}}


class MQTTContextDispatchTests(unittest.TestCase):
    """A packet whose octets name no version takes the context's, or is refused."""

    def test_the_context_names_the_member(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTT, MQTTContext
        from pcapkit.protocols.application.mqttv5.protocol import MQTTv5
        from pcapkit.protocols.application.mqttv311.protocol import MQTTv311

        for version, member in ((4, MQTTv311), (5, MQTTv5)):
            for octets in (PUBLISH, b'\xc0\x00', bytes.fromhex('40020001'), b'\xe0\x00'):
                with self.subTest(version=version, octets=octets.hex()):
                    layer = MQTT(octets, context=MQTTContext(version))
                    self.assertIs(type(layer), member)
                    self.assertEqual((layer.info.version, layer.data), (version, octets))

    def test_the_octets_win_over_the_context(self) -> None:
        """A CONNECT names its own version, whatever the context's."""
        from pcapkit.protocols.application.mqtt.protocol import MQTT, MQTTContext
        from pcapkit.protocols.application.mqttv5.protocol import MQTTv5

        self.assertIs(type(MQTT(connect(5), context=MQTTContext(4))), MQTTv5)

    def test_without_a_context_the_packet_is_refused(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTT
        from pcapkit.utilities.exceptions import ProtocolError

        for octets, name in ((PUBLISH, 'PUBLISH'), (b'\xc0\x00', 'PINGREQ'), (bytes.fromhex('40020001'), 'PUBACK'),
                             (b'\xe0\x00', 'DISCONNECT')):
            with self.subTest(octets=octets.hex()):
                with self.assertRaisesRegex(ProtocolError, f'^MQTT: no version in a {name} packet; give an '
                                                           'MQTTContext rather than guess$'):
                    MQTT(octets)

    def test_what_names_no_packet_is_refused(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTT
        from pcapkit.utilities.exceptions import ProtocolError

        for octets, message in (
                (b'\x00\x00', r'^MQTT: invalid packet type: 0, forbidden$'),
                (b'\x30\x80', r'^MQTT: invalid Remaining Length: the packet ends before its last octet$'),
                (b'\x30\xff\xff\xff\xff', r'^MQTT: invalid Remaining Length: not terminated within four octets$'),
                (bytes.fromhex('100e00064d5149736470030200000000'),
                 r'^MQTT: invalid CONNECT: no Protocol Name MQTT and Protocol Level$'),
                (bytes.fromhex('100600044d515454'),
                 r'^MQTT: invalid CONNECT: no Protocol Name MQTT and Protocol Level$')):
            with self.subTest(octets=octets.hex()):
                with self.assertRaisesRegex(ProtocolError, message):
                    MQTT(octets)


if __name__ == '__main__':
    unittest.main()
