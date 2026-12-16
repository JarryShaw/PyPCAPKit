# -*- coding: utf-8 -*-
"""MQTT 3.1.1 and 5.0 over TCP port 1883 (#2977).

A layer reads as one Control Packet of MQTT 3.1.1 or of MQTT 5.0, its fixed
header, variable header and payload, and rebuilds byte for byte, as each
packet's fields make it. Further packets in a segment chain as further layers of
the member that read the first (#2536); what opens no whole packet stays raw.

"""
from __future__ import annotations

import importlib
import os
import re
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

V311 = 'pcapkit.protocols.application.mqttv311.protocol'
V5 = 'pcapkit.protocols.application.mqttv5.protocol'

#: MQTT 3.1.1, section 3.1: a CONNECT with Clean Session, a Keep Alive of 60 and
#: the Client Identifier ``clid``.
CONNECT = bytes.fromhex('1010' '00044d515454' '04' '02' '003c' '0004636c6964')
#: A CONNECT with a Will at QoS 1, a User Name and a Password.
CONNECT_ALL = bytes.fromhex('101d' '00044d515454' '04' 'ce' '0000' '000163' '0003742f31' '00026869'
                            '00027573' '000170')
#: A PUBLISH at QoS 0, to ``a/b``.
PUBLISH = bytes.fromhex('300a' '0003612f62' '68656c6c6f')
#: A PUBLISH at QoS 1, with DUP and RETAIN.
PUBLISH_1 = bytes.fromhex('3b08' '0003612f62' '0007' '78')
#: A SUBSCRIBE to ``a/+`` at QoS 1 and ``#`` at QoS 2.
SUBSCRIBE = bytes.fromhex('820c' '0001' '0003612f2b' '01' '000123' '02')

#: MQTT 5.0, section 3.1: a CONNECT with a Session Expiry Interval and two User
#: Properties.
CONNECT_5 = bytes.fromhex('1024' '00044d515454' '05' '02' '003c' '13' '1100000e10' '2600016b000176'
                          '2600016b000177' '0004636c6964')
#: A CONNECT with Will Properties, a Will at QoS 1, a User Name and a Password.
CONNECT_5_ALL = bytes.fromhex('1024' '00044d515454' '05' 'ce' '0000' '00' '000163' '05' '1800000005'
                              '0003742f31' '00026869' '00027573' '000170')
#: A CONNACK with Session Present, an Assigned Client Identifier and Maximum QoS.
CONNACK_5 = bytes.fromhex('2010' '01' '00' '0d' '120008' '61737369676e6564' '2401')
#: A PUBLISH whose properties repeat the Subscription Identifier.
PUBLISH_5 = bytes.fromhex('3011' '0003612f62' '06' '0b01' '0b02' '0101' '68656c6c6f')
#: A PUBLISH at QoS 1 whose empty Topic Name a Topic Alias stands for.
PUBLISH_5_ALIAS = bytes.fromhex('3209' '0000' '0003' '03' '230004' '78')
#: A SUBSCRIBE with a Subscription Identifier, and Subscription Options.
SUBSCRIBE_5 = bytes.fromhex('820f' '0001' '02' '0b07' '0003612f2b' '01' '000123' '2e')
#: An AUTH continuing a SCRAM exchange.
AUTH = bytes.fromhex('f00e' '18' '0c' '150005534352414d' '16000101')
#: Properties of each type of MQTT 5.0, section 2.2.2.2: a Byte, a Four Byte
#: Integer, UTF-8 Encoded Strings, Binary Data, a Variable Byte Integer, a Two
#: Byte Integer and a UTF-8 String Pair.
PROPERTIES = bytes.fromhex('0101' '02000000ff' '0300016a' '08000172' '0900020102' '0b8001' '230001'
                           '26000161000162')
#: A PUBLISH at QoS 0 with no properties, valid in either member.
PUBLISH_EITHER = bytes.fromhex('3004' '000161' '00')


def _segment(payload: 'bytes', srcport: 'int' = 40000, dstport: 'int' = 1883) -> 'bytes':
    """A TCP segment carrying ``payload``, with no options."""
    return struct.pack('!HHIIBBHHH', srcport, dstport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


def _pcap(case: 'unittest.TestCase', *payloads: 'bytes') -> 'str':
    """Write each payload as an Ethernet, IPv4 and TCP frame to port 1883, in a
    directory ``case`` removes."""
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-mqtt-')
    case.addCleanup(tmpdir.cleanup)
    path = os.path.join(tmpdir.name, 'mqtt.pcap')
    with open(path, 'wb') as file:
        file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for index, payload in enumerate(payloads):
            tcp = _segment(payload)
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), index, 0, 64, 6, 0,
                                 bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
            frame = bytes(12) + b'\x08\x00' + header + tcp
            file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)
    return path


class MQTTTestCase(unittest.TestCase):
    """Shared assertions, for the member :attr:`MEMBER` names."""

    MEMBER = V311

    @property
    def klass(self) -> 'Any':
        """The member class, from the current import."""
        name = 'MQTTv311' if self.MEMBER == V311 else 'MQTTv5'
        return getattr(importlib.import_module(self.MEMBER), name)

    def assertRoundTrip(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw``, check it rebuilds from its data model, and return the layer."""
        from pcapkit.protocols.application.mqtt.protocol import MQTT

        layer = self.klass(raw)
        self.assertEqual(layer.data, raw)
        self.assertEqual(self.klass.from_data(layer.info).data, raw)
        self.assertEqual(self.klass.from_data(layer.info.to_dict()).data, raw)
        self.assertEqual(MQTT.from_data(layer.info).data, raw)
        return layer

    def assertClean(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` reads and rebuilds without a warning, and return the layer."""
        with self.subTest(raw=raw.hex()), warnings.catch_warnings():
            warnings.simplefilter('error')
            return self.assertRoundTrip(raw)

    def assertMakes(self, raw: 'bytes', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, which parses and rebuilds as made."""
        with self.subTest(fields=fields):
            self.assertEqual(self.klass.from_fields(**fields).data.hex(), raw.hex())
            self.assertClean(raw)

    def assertRefuses(self, pattern: 'str', /, **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make nothing, as ``pattern`` says."""
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaisesRegex(ProtocolError, pattern):
                self.klass.from_fields(**fields)

    def assertNotRead(self, raw: 'bytes', message: 'str') -> 'None':  # pylint: disable=invalid-name
        """Check ``raw`` is refused, as ``message`` says."""
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(raw=raw.hex()), self.assertRaisesRegex(ProtocolError, message):
            self.klass(raw)

    def assertReadsOn(self, raw: 'bytes', message: 'str') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` breaks the rule ``message`` names: it reads on with a
        warning, rebuilds with it, and the fields it holds make nothing."""
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw.hex()):
            with self.assertWarnsRegex(ProtocolWarning, message):
                layer = self.klass(raw)
            self.assertEqual(layer.data, raw)
            with self.assertWarnsRegex(ProtocolWarning, message):
                self.assertEqual(self.klass.from_data(layer.info).data, raw)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                fields = self.klass._make_data(layer.info)  # pylint: disable=protected-access
            with self.assertRaisesRegex(ProtocolError, message):
                self.klass.from_fields(**fields)
        return layer

    def assertQuiet(self, raw: 'bytes') -> 'None':  # pylint: disable=invalid-name
        """Check ``raw`` reads, rebuilds and makes from its fields without a warning."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw.hex()), warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            layer = self.assertRoundTrip(raw)
            fields = self.klass._make_data(layer.info)  # pylint: disable=protected-access
            self.assertEqual(self.klass.from_fields(**fields).data, raw)

    def assertWarnsOn(self, raw: 'bytes') -> 'None':  # pylint: disable=invalid-name
        """Check ``raw`` reads with a warning."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw.hex()), self.assertWarns(ProtocolWarning):
            self.klass(raw)


class MQTTv311PacketTests(MQTTTestCase):
    """Each packet type of MQTT 3.1.1 reads its fields and rebuilds."""

    def test_connect(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType
        from pcapkit.const.mqtt.qos import QoS

        info = self.assertClean(CONNECT).info
        self.assertEqual((info.version, info.type, info.length, info.flags, info.clean_session, info.will_qos,
                          info.will_retain, info.reserved, info.keep_alive, info.client_id),
                         (4, PacketType.CONNECT, 16, 0, True, QoS.At_most_once_delivery, False, False, 60, 'clid'))
        self.assertEqual((info.will_topic, info.will_message, info.username, info.password), (None,) * 4)
        info = self.assertClean(CONNECT_ALL).info
        self.assertEqual((info.clean_session, info.will_qos, info.client_id, info.will_topic, info.will_message,
                          info.username, info.password),
                         (True, QoS.At_least_once_delivery, 'c', 't/1', b'hi', 'us', b'p'))

    def test_connack(self) -> None:
        from pcapkit.const.mqtt.connect_return_code import ConnectReturnCode

        info = self.assertClean(bytes.fromhex('20020100')).info
        self.assertEqual((info.session_present, info.reserved, info.return_code),
                         (True, 0, ConnectReturnCode.Connection_Accepted))
        self.assertEqual(int(self.assertClean(bytes.fromhex('20020005')).info.return_code), 5)

    def test_publish(self) -> None:
        from pcapkit.const.mqtt.qos import QoS

        info = self.assertClean(PUBLISH).info
        self.assertEqual((info.dup, info.qos, info.retain, info.topic, info.packet_id, info.message),
                         (False, QoS.At_most_once_delivery, False, 'a/b', None, b'hello'))
        info = self.assertClean(PUBLISH_1).info
        self.assertEqual((info.dup, info.qos, info.retain, info.topic, info.packet_id, info.message),
                         (True, QoS.At_least_once_delivery, True, 'a/b', 7, b'x'))
        self.assertEqual(self.assertClean(bytes.fromhex('34050001610002')).info.qos, QoS.Exactly_once_delivery)

    def test_acknowledgements(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType

        for raw, type_, flags in (('40020009', PacketType.PUBACK, 0), ('50020009', PacketType.PUBREC, 0),
                                  ('62020009', PacketType.PUBREL, 2), ('70020009', PacketType.PUBCOMP, 0),
                                  ('b0020009', PacketType.UNSUBACK, 0)):
            info = self.assertClean(bytes.fromhex(raw)).info
            self.assertEqual((info.type, info.flags, info.packet_id), (type_, flags, 9))

    def test_subscriptions(self) -> None:
        from pcapkit.const.mqtt.qos import QoS

        info = self.assertClean(SUBSCRIBE).info
        self.assertEqual((info.flags, info.packet_id), (2, 1))
        self.assertEqual([(entry.topic_filter, entry.qos, entry.reserved) for entry in info.subscriptions],
                         [('a/+', QoS.At_least_once_delivery, 0), ('#', QoS.Exactly_once_delivery, 0)])
        info = self.assertClean(bytes.fromhex('90050001000180')).info
        self.assertEqual([int(code) for code in info.return_codes], [0, 1, 0x80])
        info = self.assertClean(bytes.fromhex('a20a00010003612f62000163')).info
        self.assertEqual((info.flags, info.packet_id, info.topic_filters), (2, 1, ('a/b', 'c')))

    def test_empty(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType

        for raw, type_ in (('c000', PacketType.PINGREQ), ('d000', PacketType.PINGRESP),
                           ('e000', PacketType.DISCONNECT)):
            info = self.assertClean(bytes.fromhex(raw)).info
            self.assertEqual((info.type, info.length, info.flags), (type_, 0, 0))

    def test_a_long_remaining_length(self) -> None:
        """A Remaining Length of 321 takes two octets (section 2.2.3)."""
        layer = self.assertClean(bytes.fromhex('30c102' '000161') + bytes(318))
        self.assertEqual((layer.info.length, layer.info.length_width, len(layer.info.message), layer.length),
                         (321, 2, 318, 324))
        self.assertEqual(self.assertClean(PUBLISH).info.length_width, 1)


class MQTTv311MakeTests(MQTTTestCase):
    """Each packet type of MQTT 3.1.1 builds from its fields."""

    def test_packets(self) -> None:
        self.assertMakes(CONNECT, type=1, client_id='clid', keep_alive=60)
        self.assertMakes(CONNECT_ALL, type=1, client_id=b'c', will_topic='t/1', will_message=b'hi', will_qos=1,
                         username='us', password=b'p')
        self.assertMakes(bytes.fromhex('1013' '00044d515454' '04' '06' '0000' '0000' '0003742f31' '0000'),
                         type=1, will_topic='t/1')
        self.assertMakes(bytes.fromhex('20020100'), type=2, session_present=True)
        self.assertMakes(bytes.fromhex('20020005'), type=2, return_code=5)
        self.assertMakes(PUBLISH, type=3, topic='a/b', message=b'hello')
        self.assertMakes(PUBLISH_1, type=3, topic='a/b', qos=1, packet_id=7, message=b'x', dup=True, retain=True)
        for type_, raw in ((4, '40020009'), (6, '62020009'), (11, 'b0020009')):
            self.assertMakes(bytes.fromhex(raw), type=type_, packet_id=9)
        self.assertMakes(SUBSCRIBE, type=8, packet_id=1,
                         subscriptions=[('a/+', 1), {'topic_filter': '#', 'qos': 2}])
        self.assertMakes(bytes.fromhex('90050001000180'), type=9, packet_id=1, return_codes=[0, 1, 0x80])
        self.assertMakes(bytes.fromhex('a20a00010003612f62000163'), type=10, packet_id=1,
                         topic_filters=['a/b', b'c'])
        for type_ in (12, 13, 14):
            self.assertMakes(bytes([type_ << 4, 0]), type=type_)

    def test_enumeration_fields_take_a_member(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType
        from pcapkit.const.mqtt.qos import QoS

        self.assertMakes(PUBLISH_1, type=PacketType.PUBLISH, topic='a/b', qos=QoS.At_least_once_delivery,
                         packet_id=7, message=b'x', dup=True, retain=True)

    def test_a_data_model_rebuilds_its_entries(self) -> None:
        """A subscription given as its data model, as a rebuild hands it over."""
        self.assertMakes(SUBSCRIBE, type=8, packet_id=1, subscriptions=self.klass(SUBSCRIBE).info.subscriptions)

    def test_payload(self) -> None:
        layer = self.klass.from_fields(type=12, payload=b'\xd0\x00')
        self.assertEqual((layer.data, str(layer.protochain)), (b'\xc0\x00\xd0\x00', 'MQTT v3.1.1:MQTT v3.1.1'))

    def test_what_names_no_packet_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertRefuses(r'^MQTT v3\.1\.1: no packet type; pass type$')
        with self.assertRaisesRegex(ProtocolError, r'^MQTT v3\.1\.1: no packet type; pass type$'):
            self.klass.from_data({})
        for type_ in (0, 15):
            self.assertRefuses(f'^MQTT v3\\.1\\.1: invalid packet type: {type_}, reserved$', type=type_)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid packet type: ', type=16)

    def test_a_keyword_of_another_packet_type_is_refused(self) -> None:
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid keyword\(s\) for PINGREQ: packet_id, topic$',
                           type=12, topic='x', packet_id=1)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid keyword\(s\) for PUBLISH: flags; give dup, qos and retain$',
                           type=3, flags=0, topic='x')

    def test_a_publish_packet_identifier_goes_with_its_qos(self) -> None:
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid PUBLISH: packet_id=None at QoS 1$', type=3, topic='x', qos=1)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid PUBLISH: packet_id=1 at QoS 0$', type=3, topic='x', packet_id=1)
        self.assertRefuses(r'^MQTT v3\.1\.1: no Packet Identifier for PUBACK; pass packet_id$', type=4)

    def test_values_that_do_not_fit_are_refused(self) -> None:
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Packet Identifier: ', type=4, packet_id=65536)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Keep Alive: ', type=1, keep_alive=-1)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Topic Name: must be a str, bytes or bytearray, not 5$',
                           type=3, topic=5)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Topic Name: 65536 octets, more than 65535$',
                           type=3, topic='x' * 65536)
        self.assertRefuses(r"^MQTT v3\.1\.1: cannot encode Topic Name '\\ud800' as UTF-8$", type=3, topic='\ud800')
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Application Message: must be bytes or bytearray, not ',
                           type=3, topic='x', message='text')
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Password: must be bytes or bytearray, not ',
                           type=1, username='u', password='p')

    def test_entries_must_be_entries(self) -> None:
        for value in (5, 'a/b', b'a/b'):
            self.assertRefuses(r'^MQTT v3\.1\.1: invalid subscriptions: must be an iterable of entries, not ',
                               type=8, packet_id=1, subscriptions=value)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid subscription: 5$', type=8, packet_id=1, subscriptions=[5])
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid topic_filters: must be an iterable of entries, not ',
                           type=10, packet_id=1, topic_filters='a/b')

    def test_what_breaks_a_rule_is_refused(self) -> None:
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid PUBREL flags: 0000, not 0010$', type=6, flags=0, packet_id=1)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Topic Name: empty$', type=3)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid SUBSCRIBE: no Topic Filter$', type=8, packet_id=1)


class MQTTv311LayoutTests(MQTTTestCase):
    """What does not lay out as a packet of MQTT 3.1.1 is refused."""

    def test_the_fixed_header(self) -> None:
        for raw, message in (
                ('30', r'^MQTT v3\.1\.1: invalid packet: 1 octet\(s\), short of a fixed header$'),
                ('30ffffffff', r'^MQTT v3\.1\.1: invalid Remaining Length: not terminated within four octets$'),
                ('3080', r'^MQTT v3\.1\.1: invalid Remaining Length: the packet ends before its last octet$'),
                ('c001', r'^MQTT v3\.1\.1: invalid Remaining Length: 1, where 0 octet\(s\) follow$'),
                ('0000', r'^MQTT v3\.1\.1: invalid packet type: 0, reserved$'),
                ('f000', r'^MQTT v3\.1\.1: invalid packet type: 15, reserved$')):
            self.assertNotRead(bytes.fromhex(raw), message)

    def test_the_fields(self) -> None:
        for raw, message in (
                ('100e' '00064d5149736470' '03' '02' '0000' '0000', r'^MQTT v3\.1\.1: invalid Protocol Name: '),
                ('100c' '00044d515454' '05' '02' '003c' '0000', r'^MQTT v3\.1\.1: invalid Protocol Level: 5$'),
                ('1011' '00044d515454' '04' '02' '003c' '0004636c6964' '00',
                 r'^MQTT v3\.1\.1: invalid CONNECT: 1 octet\(s\) after its last field$'),
                ('2003' '000000', r'^MQTT v3\.1\.1: invalid CONNACK Remaining Length: 3, not 2$'),
                ('4003' '000900', r'^MQTT v3\.1\.1: invalid PUBACK Remaining Length: 3, not 2$'),
                ('e001' '00', r'^MQTT v3\.1\.1: invalid DISCONNECT Remaining Length: 1, not 0$'),
                ('3003' '000561', r'^MQTT v3\.1\.1: invalid Topic Name length: 5, where 1 octet\(s\) follow$'),
                ('3203' '000161', r'^MQTT v3\.1\.1: invalid Packet Identifier: the packet ends 2 octet\(s\) short$'),
                ('8205' '0001' '000161',
                 r'^MQTT v3\.1\.1: invalid Requested QoS: the packet ends 1 octet\(s\) short$')):
            self.assertNotRead(bytes.fromhex(raw), message)


class MQTTv311ConformanceTests(MQTTTestCase):
    """A packet breaking a format or value rule reads on with a warning (MQTT 3.1.1)."""

    def test_the_fixed_header_flags(self) -> None:
        for raw, message in (
                ('60020001', r'^MQTT v3\.1\.1: invalid PUBREL flags: 0000, not 0010$'),
                ('c100', r'^MQTT v3\.1\.1: invalid PINGREQ flags: 0001, not 0000$'),
                ('36050001610001', r'^MQTT v3\.1\.1: invalid PUBLISH QoS: 3, reserved$'),
                ('3803000161', r'^MQTT v3\.1\.1: invalid PUBLISH: DUP flag set at QoS 0$')):
            self.assertReadsOn(bytes.fromhex(raw), message)

    def test_strings(self) -> None:
        layer = self.assertReadsOn(bytes.fromhex('30030001ff'), r'^MQTT v3\.1\.1: invalid Topic Name: not well-formed ')
        self.assertEqual(layer.info.topic, b'\xff')
        self.assertReadsOn(bytes.fromhex('3003000100'), r'^MQTT v3\.1\.1: invalid Topic Name: holds U\+0000$')

    def test_packet_identifiers(self) -> None:
        for raw, message in (
                ('8206000000016100', r'^MQTT v3\.1\.1: invalid SUBSCRIBE Packet Identifier: 0$'),
                ('a2050000000161', r'^MQTT v3\.1\.1: invalid UNSUBSCRIBE Packet Identifier: 0$'),
                ('32050001610000', r'^MQTT v3\.1\.1: invalid PUBLISH Packet Identifier: 0$')):
            self.assertReadsOn(bytes.fromhex(raw), message)

    def test_connect(self) -> None:
        for flags, tail, message in (
                ('03', '', r'^MQTT v3\.1\.1: invalid CONNECT: reserved flag set$'),
                ('0a', '', r'^MQTT v3\.1\.1: invalid CONNECT: Will QoS or Will Retain set without the Will Flag$'),
                ('22', '', r'^MQTT v3\.1\.1: invalid CONNECT: Will QoS or Will Retain set without the Will Flag$'),
                ('1e', '0001740000', r'^MQTT v3\.1\.1: invalid Will QoS: 3, reserved$'),
                ('42', '0000', r'^MQTT v3\.1\.1: invalid CONNECT: Password Flag set without the User Name Flag$'),
                ('00', '', r'^MQTT v3\.1\.1: invalid CONNECT: empty Client Identifier without Clean Session$'),
                ('06', '0001230000', r'^MQTT v3\.1\.1: invalid Will Topic: holds a wildcard character$')):
            body = bytes.fromhex('00044d515454' '04' + flags + '003c' '0000' + tail)
            self.assertReadsOn(bytes([0x10, len(body)]) + body, message)

    def test_connack(self) -> None:
        self.assertReadsOn(bytes.fromhex('20020200'), r'^MQTT v3\.1\.1: invalid CONNACK: reserved flag set$')
        self.assertReadsOn(bytes.fromhex('20020105'), r'^MQTT v3\.1\.1: invalid CONNACK: Session Present with code 5$')

    def test_topics(self) -> None:
        self.assertReadsOn(bytes.fromhex('30020000'), r'^MQTT v3\.1\.1: invalid Topic Name: empty$')
        for raw in ('3003000123', '300300012b'):
            self.assertReadsOn(bytes.fromhex(raw), r'^MQTT v3\.1\.1: invalid Topic Name: holds a wildcard character$')
        for topic, clean in (('a#', False), ('#/a', False), ('a+', False), ('+a/b', False), ('+', True),
                             ('+/+', True), ('a/+/b', True), ('#', True), ('a/#', True), ('+/#', True), ('/', True)):
            raw = bytes([0x82, 5 + len(topic), 0, 1, 0, len(topic)]) + topic.encode() + b'\x00'
            if clean:
                self.assertClean(raw)
            else:
                self.assertReadsOn(raw, f'^MQTT v3\\.1\\.1: invalid Topic Filter: {re.escape(repr(topic))} misplaces a '
                                        'wildcard character$')
        self.assertReadsOn(bytes.fromhex('82050001000000'), r'^MQTT v3\.1\.1: invalid Topic Filter: empty$')
        self.assertReadsOn(bytes.fromhex('a20400010000'), r'^MQTT v3\.1\.1: invalid Topic Filter: empty$')

    def test_subscriptions(self) -> None:
        self.assertReadsOn(bytes.fromhex('82020001'), r'^MQTT v3\.1\.1: invalid SUBSCRIBE: no Topic Filter$')
        self.assertReadsOn(bytes.fromhex('a2020001'), r'^MQTT v3\.1\.1: invalid UNSUBSCRIBE: no Topic Filter$')
        self.assertReadsOn(bytes.fromhex('8206000100016103'), r'^MQTT v3\.1\.1: invalid Requested QoS: 3, reserved$')
        layer = self.assertReadsOn(bytes.fromhex('8206000100016104'),
                                   r'^MQTT v3\.1\.1: invalid Requested QoS: reserved bits 0x1 set$')
        self.assertEqual(layer.info.subscriptions[0].reserved, 1)
        self.assertReadsOn(bytes.fromhex('9003000103'), r'^MQTT v3\.1\.1: invalid SUBACK return code: 0x03, reserved$')


class MQTTv311MimicTests(MQTTTestCase):
    """The rules under :data:`~pcapkit.utilities.config.MIMIC` (MQTT 3.1.1)."""

    def test_each_engine(self) -> None:
        # A PUBREL whose flags are 0, a PUBLISH with an empty topic, and one at QoS 3.
        cases = (bytes.fromhex('60020001'), bytes.fromhex('30020000'), bytes.fromhex('36050001610001'))
        for value, quiet in (('wireshark', (True, False, True)), ('scapy', (True, True, False)),
                             ('dpkt', (False, False, False)), (None, (False, False, False))):
            with self.subTest(mimic=value), mimic(value):
                for raw, expected in zip(cases, quiet):
                    if expected:
                        self.assertQuiet(raw)
                    else:
                        self.assertWarnsOn(raw)


class MQTTv311VariableByteIntegerTests(MQTTTestCase):
    """A Remaining Length of more octets than its value takes reads on, keeps its
    octets, and builds under a mimic accepting it (Table 2.4, section 2.2.3)."""

    #: A PINGREQ whose Remaining Length of 0 takes two octets, and a PUBLISH whose
    #: Remaining Length of 4 takes three.
    CASES = (bytes.fromhex('c08000'), bytes.fromhex('30848000' '000161' '00'))
    MESSAGE = r'^MQTT v3\.1\.1: invalid Remaining Length: {} octets for {}, not the fewest$'

    def test_each_engine(self) -> None:
        for value, quiet in (('wireshark', True), ('scapy', True), ('dpkt', False), (None, False)):
            with self.subTest(mimic=value), mimic(value):
                for raw, (width, length) in zip(self.CASES, ((2, 0), (3, 4))):
                    if quiet:
                        self.assertQuiet(raw)
                        info = self.klass(raw).info
                    else:
                        info = self.assertReadsOn(raw, self.MESSAGE.format(width, length)).info
                    self.assertEqual((info.length, info.length_width), (length, width))

    def test_a_construction_takes_the_width(self) -> None:
        self.assertMakes(bytes.fromhex('c000'), type=12, length_width=1)
        self.assertRefuses(self.MESSAGE.format(2, 0), type=12, length_width=2)
        for value in ('wireshark', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(self.klass.from_fields(type=12, length_width=2).data, self.CASES[0])
                self.assertEqual(self.klass.from_fields(type=3, topic='a', message=b'\x00', length_width=3).data,
                                 self.CASES[1])
                self.assertEqual(self.klass.from_fields(type=12, length_width=4).data, bytes.fromhex('c0808080' '00'))

    def test_a_width_that_does_not_fit_is_refused(self) -> None:
        for width in (0, 5, True, '2', 2.0):
            self.assertRefuses(f'^MQTT v3\\.1\\.1: invalid Remaining Length width: {re.escape(repr(width))}, '
                               'not 1 to 4 octets for 0$', type=12, length_width=width)
        self.assertRefuses(r'^MQTT v3\.1\.1: invalid Remaining Length width: 1, not 2 to 4 octets for 321$',
                           type=3, topic='a', message=bytes(318), length_width=1)


class MQTTv5PacketTests(MQTTTestCase):
    """Each packet type of MQTT 5.0 reads its fields and rebuilds."""

    MEMBER = V5

    def test_connect(self) -> None:
        from pcapkit.const.mqtt.property_identifier import PropertyIdentifier

        info = self.assertClean(CONNECT_5).info
        self.assertEqual((info.version, info.clean_start, info.keep_alive, info.client_id, info.will_properties),
                         (5, True, 60, 'clid', None))
        self.assertEqual([(entry.identifier, entry.value) for entry in info.properties],
                         [(PropertyIdentifier.Session_Expiry_Interval, 3600),
                          (PropertyIdentifier.User_Property, ('k', 'v')),
                          (PropertyIdentifier.User_Property, ('k', 'w'))])
        info = self.assertClean(CONNECT_5_ALL).info
        self.assertEqual((info.properties, info.client_id, info.will_topic, info.will_message, info.username,
                          info.password), ((), 'c', 't/1', b'hi', 'us', b'p'))
        self.assertEqual([(entry.identifier, entry.value) for entry in info.will_properties],
                         [(PropertyIdentifier.Will_Delay_Interval, 5)])

    def test_connack(self) -> None:
        from pcapkit.const.mqtt.property_identifier import PropertyIdentifier

        info = self.assertClean(CONNACK_5).info
        self.assertEqual((info.session_present, info.reserved, int(info.reason)), (True, 0, 0))
        self.assertEqual([(entry.identifier, entry.value) for entry in info.properties],
                         [(PropertyIdentifier.Assigned_Client_Identifier, 'assigned'),
                          (PropertyIdentifier.Maximum_QoS, 1)])
        self.assertEqual(int(self.assertClean(bytes.fromhex('2003008700')).info.reason), 0x87)

    def test_publish(self) -> None:
        from pcapkit.const.mqtt.property_identifier import PropertyIdentifier

        info = self.assertClean(PUBLISH_5).info
        self.assertEqual((info.topic, info.packet_id, info.message), ('a/b', None, b'hello'))
        self.assertEqual([(entry.identifier, entry.value) for entry in info.properties],
                         [(PropertyIdentifier.Subscription_Identifier, 1),
                          (PropertyIdentifier.Subscription_Identifier, 2),
                          (PropertyIdentifier.Payload_Format_Indicator, 1)])
        info = self.assertClean(PUBLISH_5_ALIAS).info
        self.assertEqual((info.topic, info.packet_id, info.message), ('', 3, b'x'))
        self.assertEqual(self.assertClean(PUBLISH_EITHER).info.message, b'')

    def test_every_property_type(self) -> None:
        raw = bytes([0x30, 4 + len(PROPERTIES)]) + bytes.fromhex('000161') + bytes([len(PROPERTIES)]) + PROPERTIES
        values = [entry.value for entry in self.assertClean(raw).info.properties]
        self.assertEqual(values, [1, 255, 'j', 'r', b'\x01\x02', 128, 1, ('a', 'b')])

    def test_publish_responses(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType

        for type_, reason in ((PacketType.PUBACK, 0x10), (PacketType.PUBREC, 0x80), (PacketType.PUBREL, 0x92),
                              (PacketType.PUBCOMP, 0x92)):
            head = bytes([type_ << 4 | (2 if type_ == PacketType.PUBREL else 0)])
            info = self.assertClean(head + bytes.fromhex('020009')).info
            self.assertEqual((info.type, info.packet_id, info.reason, info.properties), (type_, 9, None, None))
            info = self.assertClean(head + bytes.fromhex('030009') + bytes([reason])).info
            self.assertEqual((int(info.reason), info.properties), (reason, None))
            info = self.assertClean(head + bytes.fromhex('0a000900061f0003776879')).info
            self.assertEqual((int(info.reason), [entry.value for entry in info.properties]), (0, ['why']))
            self.assertEqual(self.assertClean(head + bytes.fromhex('0400090000')).info.properties, ())

    def test_subscribe(self) -> None:
        from pcapkit.const.mqtt.qos import QoS

        info = self.assertClean(SUBSCRIBE_5).info
        self.assertEqual((info.packet_id, [entry.value for entry in info.properties]), (1, [7]))
        self.assertEqual([(entry.topic_filter, entry.qos, entry.no_local, entry.retain_as_published,
                           int(entry.retain_handling), entry.reserved) for entry in info.subscriptions],
                         [('a/+', QoS.At_least_once_delivery, False, False, 0, 0),
                          ('#', QoS.Exactly_once_delivery, True, True, 2, 0)])

    def test_subscribe_responses(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType

        info = self.assertClean(bytes.fromhex('9006000100000180')).info
        self.assertEqual((info.type, info.packet_id, info.properties, [int(code) for code in info.reasons]),
                         (PacketType.SUBACK, 1, (), [0, 1, 0x80]))
        info = self.assertClean(bytes.fromhex('b0050001000011')).info
        self.assertEqual((info.type, [int(code) for code in info.reasons]), (PacketType.UNSUBACK, [0, 0x11]))
        info = self.assertClean(bytes.fromhex('a20b0001000003612f62000163')).info
        self.assertEqual((info.properties, info.topic_filters), ((), ('a/b', 'c')))

    def test_empty_and_reason_packets(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType

        for raw, type_ in (('c000', PacketType.PINGREQ), ('d000', PacketType.PINGRESP)):
            self.assertEqual(self.assertClean(bytes.fromhex(raw)).info.type, type_)
        for raw, reason, properties in ((b'\xe0\x00', None, None), (b'\xe0\x01\x04', 4, None),
                                        (bytes.fromhex('e0088c061f0003627965'), 0x8C, ['bye']),
                                        (b'\xe0\x02\x00\x00', 0, []), (b'\xf0\x00', None, None),
                                        (AUTH, 0x18, ['SCRAM', b'\x01'])):
            info = self.assertClean(raw).info
            self.assertEqual(None if info.reason is None else int(info.reason), reason)
            self.assertEqual(None if info.properties is None else [entry.value for entry in info.properties],
                             properties)


class MQTTv5MakeTests(MQTTTestCase):
    """Each packet type of MQTT 5.0 builds from its fields."""

    MEMBER = V5

    def test_packets(self) -> None:
        self.assertMakes(CONNECT_5, type=1, client_id='clid', keep_alive=60,
                         properties=[(0x11, 3600), {'identifier': 0x26, 'value': ('k', 'v')}, (0x26, ('k', 'w'))])
        self.assertMakes(CONNECT_5_ALL, type=1, client_id='c', will_properties=[(0x18, 5)], will_topic='t/1',
                         will_message=b'hi', will_qos=1, username='us', password=b'p')
        self.assertMakes(bytes.fromhex('1015' '00044d515454' '05' '06' '0000' '00' '0000' '00' '0003742f31' '0000'),
                         type=1, will_topic='t/1')
        self.assertMakes(CONNACK_5, type=2, session_present=True, properties=[(0x12, 'assigned'), (0x24, 1)])
        self.assertMakes(bytes.fromhex('2003000000'), type=2)
        self.assertMakes(PUBLISH_5, type=3, topic='a/b', message=b'hello', properties=[(0x0B, 1), (0x0B, 2), (1, 1)])
        self.assertMakes(PUBLISH_5_ALIAS, type=3, qos=1, packet_id=3, properties=[(0x23, 4)], message=b'x')
        for type_, reason in ((4, 0x10), (5, 0x80), (6, 0x92), (7, 0x92)):
            head = bytes([type_ << 4 | (2 if type_ == 6 else 0)])
            self.assertMakes(head + bytes.fromhex('020009'), type=type_, packet_id=9)
            self.assertMakes(head + bytes.fromhex('030009') + bytes([reason]), type=type_, packet_id=9, reason=reason)
            self.assertMakes(head + bytes.fromhex('0a000900061f0003776879'), type=type_, packet_id=9,
                             properties=[(0x1F, 'why')])
        self.assertMakes(SUBSCRIBE_5, type=8, packet_id=1, properties=[(0x0B, 7)],
                         subscriptions=[('a/+', 1), {'topic_filter': '#', 'qos': 2, 'no_local': True,
                                                     'retain_as_published': True, 'retain_handling': 2}])
        self.assertMakes(bytes.fromhex('9006000100000180'), type=9, packet_id=1, reasons=[0, 1, 0x80])
        self.assertMakes(bytes.fromhex('a20b0001000003612f62000163'), type=10, packet_id=1,
                         topic_filters=['a/b', b'c'])
        self.assertMakes(bytes.fromhex('b0050001000011'), type=11, packet_id=1, reasons=[0, 0x11])
        for type_ in (12, 13, 14, 15):
            self.assertMakes(bytes([type_ << 4, 0]), type=type_)
        self.assertMakes(b'\xe0\x01\x04', type=14, reason=4)
        self.assertMakes(bytes.fromhex('e0088c061f0003627965'), type=14, reason=0x8C, properties=[(0x1F, 'bye')])
        self.assertMakes(AUTH, type=15, reason=0x18, properties=[(0x15, 'SCRAM'), (0x16, b'\x01')])

    def test_every_property_type(self) -> None:
        layer = self.klass.from_fields(type=3, topic='a', properties=[
            (0x01, 1), (0x02, 255), (0x03, 'j'), (0x08, b'r'), (0x09, b'\x01\x02'), (0x0B, 128), (0x23, 1),
            (0x26, (b'a', 'b'))])
        self.assertEqual(layer.data[6:], PROPERTIES)

    def test_a_data_model_rebuilds_its_entries(self) -> None:
        info = self.klass(SUBSCRIBE_5).info
        self.assertMakes(SUBSCRIBE_5, type=8, packet_id=1, properties=info.properties, subscriptions=info.subscriptions)

    def test_properties_must_be_properties(self) -> None:
        for properties, message in (
                ([(0x7F, 1)], r'^MQTT v5\.0: invalid Property Identifier: 0x7f, unassigned$'),
                ([(0x26, 'x')], r"^MQTT v5\.0: invalid User_Property: must be a \(name, value\) pair, not 'x'$"),
                ([5], r'^MQTT v5\.0: invalid property: 5$'),
                (5, r'^MQTT v5\.0: invalid properties: must be an iterable of entries, not '),
                ([(0x1F, 5)], r'^MQTT v5\.0: invalid Reason_String: must be a str, bytes or bytearray, not 5$')):
            self.assertRefuses(message, type=14, reason=0, properties=properties)

    def test_what_names_no_packet_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertRefuses(r'^MQTT v5\.0: no packet type; pass type$')
        with self.assertRaisesRegex(ProtocolError, r'^MQTT v5\.0: no packet type; pass type$'):
            self.klass.from_data({})
        self.assertRefuses(r'^MQTT v5\.0: invalid packet type: 0, reserved$', type=0)
        self.assertRefuses(r'^MQTT v5\.0: invalid keyword\(s\) for PINGREQ: reason$', type=12, reason=0)
        self.assertRefuses(r'^MQTT v5\.0: invalid keyword\(s\) for PUBLISH: flags; give dup, qos and retain$',
                           type=3, flags=0, topic='x')
        self.assertRefuses(r'^MQTT v5\.0: invalid PUBLISH: packet_id=None at QoS 2$', type=3, topic='x', qos=2)
        self.assertRefuses(r'^MQTT v5\.0: no Packet Identifier for SUBACK; pass packet_id$', type=9)
        self.assertRefuses(r'^MQTT v5\.0: invalid subscription: \(1, 2, 3\)$', type=8, packet_id=1,
                           subscriptions=[(1, 2, 3)])

    def test_what_breaks_a_rule_is_refused(self) -> None:
        self.assertRefuses(r'^MQTT v5\.0: invalid DISCONNECT property: Payload_Format_Indicator$',
                           type=14, reason=0, properties=[(1, 1)])
        self.assertRefuses(r'^MQTT v5\.0: invalid PUBREL Reason Code: 0x10$', type=6, packet_id=1, reason=0x10)
        self.assertRefuses(r'^MQTT v5\.0: invalid Topic Name: empty$', type=3)


class MQTTv5LayoutTests(MQTTTestCase):
    """What does not lay out as a packet of MQTT 5.0 is refused."""

    MEMBER = V5

    def test_the_fields(self) -> None:
        for raw, message in (
                ('0000', r'^MQTT v5\.0: invalid packet type: 0, reserved$'),
                ('100c' '00044d515454' '04' '02' '003c' '0000', r'^MQTT v5\.0: invalid Protocol Version: 4$'),
                ('100f' '00064d5149736470' '05' '02' '0000' '00' '0000', r'^MQTT v5\.0: invalid Protocol Name: '),
                ('e003' '00' '05' '00', r'^MQTT v5\.0: invalid Property Length: 5, where 1 octet\(s\) follow$'),
                ('e004' '00' '02' '7f00', r'^MQTT v5\.0: invalid Property Identifier: 0x7f, unassigned$'),
                ('e004' '00' '02' '1100', r'^MQTT v5\.0: invalid Session_Expiry_Interval: the packet ends '),
                ('e003' '000000', r'^MQTT v5\.0: invalid DISCONNECT: 1 octet\(s\) after its last field$'),
                ('c001' '00', r'^MQTT v5\.0: invalid PINGREQ Remaining Length: 1, not 0$'),
                ('2002' '0000', r'^MQTT v5\.0: invalid Property Length: the packet ends before its last octet$'),
                ('e004' '00' '02' '1f00', r'^MQTT v5\.0: invalid Reason_String length: the packet ends '),
                ('8206' '0001' '00' '000161', r'^MQTT v5\.0: invalid Subscription Options: the packet ends 1 ')):
            self.assertNotRead(bytes.fromhex(raw), message)


class MQTTv5ConformanceTests(MQTTTestCase):
    """A packet breaking a format or value rule reads on with a warning (MQTT 5.0)."""

    MEMBER = V5

    def test_properties(self) -> None:
        for raw, message in (
                ('e004' '00' '02' '0101', r'^MQTT v5\.0: invalid DISCONNECT property: Payload_Format_Indicator$'),
                ('e00c' '00' '0a' '1100000001' '1100000002',
                 r'^MQTT v5\.0: invalid DISCONNECT property: Session_Expiry_Interval more than once$'),
                ('300a' '000161' '06' '230001' '230001', r'^MQTT v5\.0: invalid PUBLISH property: Topic_Alias more '),
                ('2005' '0000' '02' '2402', r'^MQTT v5\.0: invalid Maximum_QoS: 2, not 0 or 1$'),
                ('3007' '000178' '03' '230000', r'^MQTT v5\.0: invalid Topic_Alias: 0$'),
                ('8209' '0001' '02' '0b00' '000161' '00', r'^MQTT v5\.0: invalid Subscription_Identifier: 0$'),
                ('e006' '00' '04' '1f0001ff', r'^MQTT v5\.0: invalid Reason_String: not well-formed UTF-8$'),
                ('1015' '00044d515454' '05' '06' '0000' '00' '0000' '02' '1701' '000174' '0000',
                 r'property: Request_Problem_Information$')):
            self.assertReadsOn(bytes.fromhex(raw), message)

    def test_reasons(self) -> None:
        for raw, message in (
                ('2003' '00' '04' '00', r'^MQTT v5\.0: invalid CONNACK Reason Code: 0x04$'),
                ('6203' '0009' '10', r'^MQTT v5\.0: invalid PUBREL Reason Code: 0x10$'),
                ('4003' '0009' '92', r'^MQTT v5\.0: invalid PUBACK Reason Code: 0x92$'),
                ('9004' '0001' '00' '11', r'^MQTT v5\.0: invalid SUBACK Reason Code: 0x11$'),
                ('b004' '0001' '00' '01', r'^MQTT v5\.0: invalid UNSUBACK Reason Code: 0x01$'),
                ('e001' '01', r'^MQTT v5\.0: invalid DISCONNECT Reason Code: 0x01$'),
                ('f001' '00', r'^MQTT v5\.0: invalid AUTH: a Reason Code with no Property Length$'),
                ('f002' '04' '00', r'^MQTT v5\.0: invalid AUTH Reason Code: 0x04$'),
                ('2003' '01' '87' '00', r'^MQTT v5\.0: invalid CONNACK: Session Present with code ')):
            self.assertReadsOn(bytes.fromhex(raw), message)

    def test_the_other_rules(self) -> None:
        for raw, message in (
                ('3003' '0000' '00', r'^MQTT v5\.0: invalid Topic Name: empty$'),
                ('3606' '000161' '0001' '00', r'^MQTT v5\.0: invalid PUBLISH QoS: 3, reserved$'),
                ('6002' '0009', r'^MQTT v5\.0: invalid PUBREL flags: 0000, not 0010$'),
                ('100d' '00044d515454' '05' '03' '003c' '00' '0000',
                 r'^MQTT v5\.0: invalid CONNECT: reserved flag set$'),
                ('8207' '0001' '00' '000161' '30', r'^MQTT v5\.0: invalid Retain Handling: 3, reserved$'),
                ('8207' '0001' '00' '000161' '03', r'^MQTT v5\.0: invalid Maximum QoS: 3, reserved$'),
                ('8207' '0001' '00' '000161' 'c0',
                 r'^MQTT v5\.0: invalid Subscription Options: reserved bits 0x3 set$'),
                ('8203' '0001' '00', r'^MQTT v5\.0: invalid SUBSCRIBE: no Topic Filter$'),
                ('a203' '0001' '00', r'^MQTT v5\.0: invalid UNSUBSCRIBE: no Topic Filter$'),
                ('a207' '0001' '00' '00026123',
                 r"^MQTT v5\.0: invalid Topic Filter: 'a#' misplaces a wildcard character$")):
            self.assertReadsOn(bytes.fromhex(raw), message)

    def test_what_mqtt_3_1_1_alone_refuses_is_read(self) -> None:
        """A Password without a User Name, and an empty Client Identifier without
        Clean Start (sections 3.1.2.9 and 3.1.3.1)."""
        self.assertClean(bytes.fromhex('100f' '00044d515454' '05' '42' '0000' '00' '0000' '0000'))
        self.assertClean(bytes.fromhex('100d' '00044d515454' '05' '00' '0000' '00' '0000'))


class MQTTv5MimicTests(MQTTTestCase):
    """The rules under :data:`~pcapkit.utilities.config.MIMIC` (MQTT 5.0)."""

    MEMBER = V5

    def test_each_engine(self) -> None:
        # A property its packet does not take, an empty topic, a PUBLISH at QoS 3,
        # and an AUTH of a Reason Code alone.
        cases = (bytes.fromhex('e00400020101'), bytes.fromhex('3003000000'), bytes.fromhex('3606000161000100'),
                 bytes.fromhex('f00100'))
        for value, quiet in (('wireshark', (True, False, True, True)), ('scapy', (False,) * 4),
                             ('dpkt', (False,) * 4), (None, (False,) * 4)):
            with self.subTest(mimic=value), mimic(value):
                for raw, expected in zip(cases, quiet):
                    if expected:
                        self.assertQuiet(raw)
                    else:
                        self.assertWarnsOn(raw)


class MQTTv5VariableByteIntegerTests(MQTTTestCase):
    """A Variable Byte Integer of more octets than its value takes reads on, keeps
    its octets, and builds under a mimic accepting it (section 1.5.5)."""

    MEMBER = V5

    #: Each site: the packet, its message, whether Wireshark reads it silently, and
    #: the widths its data model keeps.
    CASES = (
        # A DISCONNECT whose Remaining Length of 0 takes two octets.
        (bytes.fromhex('e08000'), 'Remaining Length: 2 octets for 0', True,
         lambda info: (info.length_width, info.properties_width), (2, None)),
        # A DISCONNECT whose Property Length of 0 takes two octets.
        (bytes.fromhex('e003' '00' '8000'), 'Property Length: 2 octets for 0', True,
         lambda info: (info.length_width, info.properties_width, info.properties), (1, 2, ())),
        # A CONNECT whose Will Properties' Property Length of 0 takes two octets.
        (bytes.fromhex('1014' '00044d515454' '05' '06' '0000' '00' '0000' '8000' '000174' '0000'),
         'Property Length: 2 octets for 0', True,
         lambda info: (info.properties_width, info.will_properties_width), (1, 2)),
        # A DISCONNECT whose Reason String's Property Identifier, 0x1F, takes two
        # octets, which Wireshark reads as one.
        (bytes.fromhex('e007' '00' '05' '9f00' '000178'), 'Property Identifier: 2 octets for 31', False,
         lambda info: [(entry.value, entry.identifier_width, entry.value_width) for entry in info.properties],
         [('x', 2, None)]),
        # A PUBLISH whose Subscription Identifier of 1 takes two octets.
        (bytes.fromhex('3007' '000161' '03' '0b8100'), 'Subscription_Identifier: 2 octets for 1', True,
         lambda info: [(entry.value, entry.identifier_width, entry.value_width) for entry in info.properties],
         [(1, 1, 2)]),
    )

    def test_each_engine(self) -> None:
        for value in ('wireshark', 'scapy', 'dpkt', None):
            with self.subTest(mimic=value), mimic(value):
                for raw, message, silent, widths, expected in self.CASES:
                    if silent and value == 'wireshark':
                        self.assertQuiet(raw)
                        info = self.klass(raw).info
                    else:
                        info = self.assertReadsOn(raw, f'^MQTT v5\\.0: invalid {message}, not the fewest$').info
                    self.assertEqual(widths(info), expected)

    def test_the_base_reads_past_one(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTT
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.assertWarnsRegex(ProtocolWarning, r'^MQTT v5\.0: invalid Remaining Length: 2 octets for 0, '):
            layer = MQTT(bytes.fromhex('f08000'))
        self.assertEqual((type(layer), layer.info.length_width), (self.klass, 2))

    def test_a_construction_takes_the_widths(self) -> None:
        made = (
            (bytes.fromhex('e08000'), {'type': 14, 'length_width': 2}),
            (bytes.fromhex('e003' '00' '8000'), {'type': 14, 'reason': 0, 'properties': (), 'properties_width': 2}),
            (bytes.fromhex('1014' '00044d515454' '05' '06' '0000' '00' '0000' '8000' '000174' '0000'),
             {'type': 1, 'will_topic': 't', 'will_properties_width': 2}),
            (bytes.fromhex('3007' '000161' '03' '0b8100'),
             {'type': 3, 'topic': 'a', 'properties': [{'identifier': 0x0B, 'value': 1, 'value_width': 2}]}),
        )
        for raw, fields in made:
            self.assertRefuses(r'^MQTT v5\.0: invalid [\w ]+: 2 octets for [01], not the fewest$', **fields)
            with mimic('wireshark'):
                self.assertEqual(self.klass.from_fields(**fields).data, raw)
        properties = [{'identifier': 0x1F, 'value': 'x', 'identifier_width': 2}]
        for value in ('wireshark', None):
            with self.subTest(mimic=value), mimic(value):
                self.assertRefuses(r'^MQTT v5\.0: invalid Property Identifier: 2 octets for 31, not the fewest$',
                                   type=14, reason=0, properties=properties)
        self.assertMakes(bytes.fromhex('e006' '00' '04' '1f000178'), type=14, reason=0,
                         properties=[{'identifier': 0x1F, 'value': 'x', 'identifier_width': 1}], properties_width=1)

    def test_a_width_that_does_not_fit_is_refused(self) -> None:
        for fields, message in (
                ({'type': 14, 'reason': 0, 'properties': (), 'properties_width': 5},
                 r'^MQTT v5\.0: invalid Property Length width: 5, not 1 to 4 octets for 0$'),
                ({'type': 14, 'reason': 0, 'properties': [{'identifier': 0x1F, 'value': 'x', 'identifier_width': 0}]},
                 r'^MQTT v5\.0: invalid Property Identifier width: 0, not 1 to 4 octets for 31$'),
                ({'type': 3, 'topic': 'a', 'properties': [{'identifier': 0x0B, 'value': 128, 'value_width': 1}]},
                 r'^MQTT v5\.0: invalid Subscription_Identifier width: 1, not 2 to 4 octets for 128$'),
                ({'type': 3, 'topic': 'a', 'properties': [{'identifier': 0x01, 'value': 1, 'value_width': 1}]},
                 r'^MQTT v5\.0: invalid Payload_Format_Indicator: value_width=1, for a value of no Variable Byte '
                 r'Integer$'),
                ({'type': 4, 'packet_id': 1, 'properties_width': 1},
                 r'^MQTT v5\.0: invalid properties_width: 1, with no properties$'),
                ({'type': 14, 'properties_width': 1}, r'^MQTT v5\.0: invalid properties_width: 1, with no properties$'),
                ({'type': 1, 'will_properties_width': 1},
                 r'^MQTT v5\.0: invalid CONNECT: will_properties_width with no Will Message$'),
                ({'type': 12, 'length_width': 5}, r'^MQTT v5\.0: invalid Remaining Length width: 5, not 1 to 4 ')):
            self.assertRefuses(message, **fields)


class MQTTChainTests(MQTTTestCase):
    """Further packets in a segment are further layers of the member that read the first (#2536)."""

    def test_packets_in_one_segment(self) -> None:
        layer = self.assertRoundTrip(PUBLISH + b'\xc0\x00' + PUBLISH_1)
        self.assertEqual(str(layer.protochain), 'MQTT v3.1.1:MQTT v3.1.1:MQTT v3.1.1')
        self.assertEqual((layer.length, layer.payload.length, layer.payload.payload.info.packet_id),
                         (len(PUBLISH), 2, 7))

    def test_a_member_chains_itself(self) -> None:
        from pcapkit.protocols.application.mqttv5.protocol import MQTTv5

        layer = MQTTv5(b'\xe0\x00' + AUTH)
        self.assertEqual(str(layer.protochain), 'MQTT v5.0:MQTT v5.0')
        self.assertEqual(MQTTv5.from_data(layer.info).data, b'\xe0\x00' + AUTH)

    def test_what_opens_no_whole_packet_stays_raw(self) -> None:
        for tail in (b'\x30', b'\x30\x05\x00', b'\x30\xff\xff\xff\xff'):
            with self.subTest(tail=tail):
                layer = self.assertRoundTrip(PUBLISH + tail)
                self.assertEqual(str(layer.protochain), 'MQTT v3.1.1:Raw')
                self.assertEqual(layer.payload.data, tail)

    def test_a_further_packet_refused_keeps_its_error(self) -> None:
        layer = self.assertRoundTrip(PUBLISH + b'\x00\x00')
        self.assertEqual(str(layer.protochain), 'MQTT v3.1.1:Raw')
        self.assertEqual(layer.payload.info.error, 'MQTT v3.1.1: invalid packet type: 0, reserved')

    def test_a_stop_at_the_layer(self) -> None:
        self.assertEqual(str(self.klass(PUBLISH + b'\xc0\x00', layer='Application').protochain), 'MQTT v3.1.1:Raw')


class MQTTDispatchTests(unittest.TestCase):
    """TCP port 1883 dispatches to the family's base, which picks the member."""

    def test_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for segment, chain in ((_segment(CONNECT), 'TCP:MQTT v3.1.1'),
                               (_segment(CONNECT_5, 1883, 40000), 'TCP:MQTT v5.0'),
                               (_segment(AUTH + b'\xe0\x00'), 'TCP:MQTT v5.0:MQTT v5.0'),
                               (_segment(bytes.fromhex('20020000') + PUBLISH), 'TCP:MQTT v3.1.1:MQTT v3.1.1')):
            with self.subTest(segment=segment[20:].hex()):
                tcp = TCP(segment)
                self.assertEqual(str(tcp.protochain), chain)
                self.assertEqual(TCP.from_data(tcp.info).data, segment)

    def test_a_packet_naming_no_version_takes_the_context(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTTContext
        from pcapkit.protocols.transport.tcp.protocol import TCP

        tcp = TCP(_segment(PUBLISH_EITHER))
        self.assertEqual(str(tcp.protochain), 'TCP:Raw')
        self.assertEqual(tcp.payload.info.error,
                         'MQTT: no version in a PUBLISH packet; give an MQTTContext rather than guess')
        for version, chain in ((4, 'TCP:MQTT v3.1.1'), (5, 'TCP:MQTT v5.0')):
            with self.subTest(version=version):
                self.assertEqual(str(TCP(_segment(PUBLISH_EITHER), context=MQTTContext(version)).protochain), chain)

    def test_an_extraction_takes_the_context(self) -> None:
        import pcapkit
        from pcapkit.protocols.application.mqtt.protocol import MQTTContext

        path = _pcap(self, CONNECT_5, PUBLISH_EITHER)
        for context, chains in ((None, ['MQTT v5.0', 'Raw']), (MQTTContext(5), ['MQTT v5.0', 'MQTT v5.0'])):
            with self.subTest(context=context), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extraction = pcapkit.extract(fin=path, store=True, engine='default', verbose=False,
                                             context=context)
                self.addCleanup(close_extractor, extraction)
                self.assertEqual([str(frame.protochain).rpartition(':')[2] for frame in extraction.frame], chains)


class MQTTProtocolTests(unittest.TestCase):
    """The family's own members, and its packages."""

    def test_members(self) -> None:
        from pcapkit.const.mqtt.packet_type import PacketType
        from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
        from pcapkit.protocols.application.mqtt.protocol import MQTT
        from pcapkit.protocols.application.mqttv5.protocol import MQTTv5
        from pcapkit.protocols.application.mqttv311.protocol import MQTTv311

        for klass, raw, name, alias in ((MQTTv311, CONNECT, 'MQTT Version 3.1.1', 'MQTT v3.1.1'),
                                        (MQTTv5, CONNECT_5, 'MQTT Version 5.0', 'MQTT v5.0')):
            with self.subTest(member=klass.__name__):
                layer = klass(raw)
                self.assertEqual((layer.name, layer.alias, layer.layer, layer.length, layer.info_name, layer.type,
                                  klass.id(), klass.__index__()),
                                 (name, alias, 'Application', len(raw), 'mqtt', PacketType.CONNECT,
                                  (klass.__name__,), 1883))
                self.assertEqual(layer.__length_hint__(), 2)
                self.assertIs(klass.index_member(), AppType_TCP.mqtt_1883)
        self.assertEqual(MQTT.id(), ('MQTTv311', 'MQTTv5'))
        self.assertIs(MQTT.index_member(), AppType_TCP.mqtt_1883)

    def test_a_call_without_octets_constructs(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTT
        from pcapkit.protocols.application.mqttv5.protocol import MQTTv5
        from pcapkit.protocols.application.mqttv311.protocol import MQTTv311
        from pcapkit.utilities.exceptions import ProtocolError

        for layer, member, data in ((MQTT(version=4, type=12), MQTTv311, b'\xc0\x00'),
                                    (MQTT(version=5, type=14, reason=4), MQTTv5, b'\xe0\x01\x04'),
                                    (MQTTv311(type=13), MQTTv311, b'\xd0\x00'),
                                    (MQTTv5(version=5, type=15), MQTTv5, b'\xf0\x00')):
            with self.subTest(member=member.__name__, data=data):
                self.assertIs(type(layer), member)
                self.assertEqual(layer.data, data)
        with self.assertRaisesRegex(ProtocolError, '^MQTT: no version to build with; pass version=4 or version=5$'):
            MQTT(type=12)
        with self.assertRaises(TypeError):
            MQTT(None)

    def test_context(self) -> None:
        from pcapkit.protocols.application.mqtt.protocol import MQTTContext
        from pcapkit.utilities.exceptions import ProtocolError

        context = MQTTContext(5)
        self.assertEqual((context.version, repr(context), MQTTContext.protocol()),
                         (5, 'MQTTContext(5)', ('MQTTv311', 'MQTTv5')))
        for version in (3, 6, True, '4', 4.0):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ProtocolError, f'^MQTT: invalid version: {version!r}$'):
                    MQTTContext(version)  # type: ignore[arg-type]

    def test_schema(self) -> None:
        from pcapkit.protocols.application.mqtt.schema import MQTT as Schema_MQTT
        from pcapkit.protocols.application.mqtt.schema import (mqtt_layer_length, mqtt_packet_length,
                                                               mqtt_variable_integer)

        self.assertEqual(Schema_MQTT(data=b'\xc0\x00', payload=b'\xd0\x00').pack(), b'\xc0\x00\xd0\x00')
        self.assertEqual([mqtt_variable_integer(data, 0) for data in (b'\x00', b'\x7f', b'\x80\x01',
                                                                      b'\xff\xff\xff\x7f', b'\x80', b'\x80' * 4)],
                         [(0, 1), (127, 1), (128, 2), (268_435_455, 4), None, None])
        self.assertEqual([mqtt_packet_length(data) for data in (b'\xc0', b'\xc0\x00', b'\x30\x02\x00', b'\x30\x80',
                                                                b'\x30\x01\x00\x00')],
                         [None, 2, None, None, 3])
        self.assertEqual([mqtt_layer_length(packet) for packet in ({}, {'test': b'\x30'}, {'test': b'\xc0\x00\x30'})],
                         [-1, 1, 2])

    def test_package_exports(self) -> None:
        import pcapkit.protocols.application.mqtt as base
        import pcapkit.protocols.application.mqttv5 as v5
        import pcapkit.protocols.application.mqttv311 as v311
        from pcapkit.protocols.application.mqtt import data as base_data
        from pcapkit.protocols.application.mqtt import schema
        from pcapkit.protocols.application.mqttv5 import data as v5_data
        from pcapkit.protocols.application.mqttv311 import data as v311_data

        self.assertEqual((base.__all__, v311.__all__, v5.__all__), (['MQTT'], ['MQTTv311'], ['MQTTv5']))
        self.assertIs(base.Schema_MQTT, schema.MQTT)
        self.assertIs(base.Data_MQTT, base_data.MQTT)
        for package, data in ((v311, v311_data), (v5, v5_data)):
            for name in data.__all__:
                with self.subTest(package=package.__name__, name=name):
                    self.assertIs(getattr(package, f'Data_{name}'), getattr(data, name))


if __name__ == '__main__':
    unittest.main()
