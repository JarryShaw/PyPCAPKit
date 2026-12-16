# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP messages at IP protocol 46, and the RFC 2205 objects they carry.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` reads the :rfc:`2205` common
header, the objects of each Message Type the RFC gives a body of objects, and the
contents of a SESSION, RSVP_HOP or TIME_VALUES object, each C-Type as the member of
its class's IANA registry. A rule broken warns on a parse and a rebuild and is refused
on a fresh construction, and each value of ``PCAPKIT_MIMIC`` follows its engine as the
page's *Mimic Mode* rows say, which :class:`TheInstalledScapyTests` checks against
Scapy 2.8.0 itself. Every octet string here is built by hand, and every message
rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import ipaddress
import logging
import struct
import unittest
import warnings
from unittest import mock

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings, mimic,
                            skip_unless_pinned)

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def obj(class_num: int, c_type: int, contents: bytes = b'', length: 'int | None' = None) -> bytes:
    """An object: its Length, ``class_num``, ``c_type`` and ``contents``."""
    return struct.pack('!HBB', 4 + len(contents) if length is None else length, class_num, c_type) + contents


def rsvp(type_: int, *objects: bytes, version: int = 1, flags: int = 0, checksum: bytes = bytes(2), ttl: int = 0,
         reserved: int = 0, length: 'int | None' = None, trailer: bytes = b'') -> bytes:
    """A message of ``objects``, its RSVP Length theirs by default, then ``trailer``."""
    body = b''.join(objects)
    return bytes((version << 4 | flags, type_)) + checksum + bytes((ttl, reserved)) \
        + struct.pack('!H', 8 + len(body) if length is None else length) + body + trailer


def ipv4(payload: bytes) -> bytes:
    """An IPv4 datagram of protocol 46 carrying ``payload``."""
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0, 64, 46, 0, bytes((192, 0, 2, 1)),
                       bytes((198, 51, 100, 1))) + payload


def ipv6(payload: bytes) -> bytes:
    """An IPv6 packet of Next Header 46 carrying ``payload``."""
    return struct.pack('!IHBB16s16s', 0x60000000, len(payload), 46, 64, ipaddress.ip_address('2001:db8::1').packed,
                       ipaddress.ip_address('2001:db8::2').packed) + payload


def checksummed(message: bytes) -> bytes:
    """``message``, its Checksum the one's complement sum of it (RFC 2205 section 3.1.1)."""
    data = message[:2] + bytes(2) + message[4:]
    total = sum(struct.unpack(f'!{len(data) // 2}H', data + bytes(len(data) % 2)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return message[:2] + struct.pack('!H', ~total & 0xFFFF) + message[4:]


#: An IPv4/UDP SESSION to 198.51.100.1 port 5004, its E_Police flag set (RFC 2205 appendix A.1).
SESSION = obj(1, 1, bytes((198, 51, 100, 1, 17, 0x01)) + struct.pack('!H', 5004))
#: An IPv4 RSVP_HOP of 192.0.2.1, LIH 7 (RFC 2205 appendix A.2).
HOP = obj(3, 1, bytes((192, 0, 2, 1)) + struct.pack('!I', 7))
#: A TIME_VALUES of a refresh period of 30 seconds (RFC 2205 appendix A.4).
TIME_VALUES = obj(5, 1, struct.pack('!I', 30000))
#: An IPv4 SENDER_TEMPLATE (RFC 2205 appendix A.10), kept as octets.
SENDER_TEMPLATE = obj(11, 1, bytes((192, 0, 2, 1)) + bytes(2) + struct.pack('!H', 4000))
#: An Int-serv SENDER_TSPEC (RFC 2210), kept as octets.
SENDER_TSPEC = obj(12, 2, bytes(8))
#: A Path message (RFC 2205 section 3.1.3).
PATH = rsvp(1, SESSION, HOP, TIME_VALUES, SENDER_TEMPLATE, SENDER_TSPEC, ttl=63)

#: A message breaking each rule, what its parse refuses or warns, and what the unset
#: mimic, Wireshark and Scapy do with it: ``refuse`` refused, ``warn`` warned of on a
#: parse and a rebuild and refused on a construction, and ``accept`` read and built
#: silently. DPKT, which reads no RSVP, is as unset everywhere.
RULES = (
    ('Vers 2', rsvp(1, SESSION, version=2), 'unsupported version: 2', 'refuse', 'accept', 'accept'),
    ('RSVP Length 4', rsvp(1, length=4), 'invalid length: 4', 'refuse', 'accept', 'refuse'),
    ('RSVP Length past the wire', rsvp(1, SESSION, length=28), 'length 28 past the 20 octet(s) on the wire',
     'refuse', 'refuse', 'refuse'),
    ('object Length 2', rsvp(1, obj(3, 1, length=2), TIME_VALUES), 'invalid object length at octet 8',
     'refuse', 'refuse', 'refuse'),
    ('object past the RSVP Length', rsvp(1, obj(5, 1, bytes(4), length=12)), 'invalid object length at octet 8',
     'refuse', 'refuse', 'refuse'),
    ('object Length 10', rsvp(1, obj(12, 2, bytes(6))), '[Class-Num 12] invalid length: 10, not a multiple of 4',
     'warn', 'accept', 'accept'),
    ('SESSION of 4 octets', rsvp(1, obj(1, 1, bytes((198, 51, 100, 1)))), '[Class-Num 1] invalid length: 8',
     'warn', 'accept', 'accept'),
    ('IPv6 SESSION of 8 octets', rsvp(1, obj(1, 2, bytes(8))), '[Class-Num 1] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('RSVP_HOP of 4 octets', rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES),
     '[Class-Num 3] invalid length: 8', 'warn', 'accept', 'accept'),
    ('TIME_VALUES of 8 octets', rsvp(1, obj(5, 1, bytes(8))), '[Class-Num 5] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('SESSION of DestAddress 0', rsvp(1, obj(1, 1, bytes(4) + bytes((17, 0)) + struct.pack('!H', 5004))),
     '[Class-Num 1] zero DestAddress or Protocol Id', 'warn', 'accept', 'accept'),
    ('SESSION of Protocol Id 0', rsvp(1, obj(1, 1, bytes((198, 51, 100, 1)) + bytes(4))),
     '[Class-Num 1] zero DestAddress or Protocol Id', 'warn', 'accept', 'accept'),
)


class TestRSVP(unittest.TestCase):
    """Pin the RSVP layer: parse against RFC 2205, build, and bind."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(data, len(data))

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    ##########################################################################
    # The message.
    ##########################################################################

    def test_a_path_message_reads_each_object(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.const.rsvp.sender_template_c_type import SenderTemplateCType
        from pcapkit.const.rsvp.sender_tspec_c_type import SenderTspecCType
        from pcapkit.const.rsvp.session_c_type import SessionCType
        from pcapkit.const.rsvp.time_values_c_type import TimeValuesCType
        from pcapkit.protocols.application.rsvp.data import Hop, Session, TimeValues

        with collect_protocol_warnings() as messages:
            packet = self._parse(PATH)
        self.assertEqual(messages, [])
        info = packet.info
        self.assertEqual((info.version, info.flags, info.type, info.checksum, info.ttl, info.reserved, info.length),
                         (1, 0, MessageType.Path, bytes(2), 63, 0, len(PATH)))
        self.assertEqual((packet.name, packet.alias, packet.length),
                         ('Resource ReSerVation Protocol', 'RSVP', len(PATH)))
        self.assertEqual([(item.length, item.class_num, item.c_type) for item in info.body], [
            (12, ClassNum.SESSION, SessionCType.IPv4), (12, ClassNum.RSVP_HOP, RSVPHopCType.IPv4),
            (8, ClassNum.TIME_VALUES, TimeValuesCType.Type_1_Time_Value),
            (12, ClassNum.SENDER_TEMPLATE, SenderTemplateCType.IPv4), (12, ClassNum.SENDER_TSPEC, SenderTspecCType.Int_serv),
        ])
        self.assertEqual([item.contents for item in info.body], [
            Session(address=ipaddress.ip_address('198.51.100.1'), protocol=TransType.UDP, police=True, reserved=0,
                    port=5004),
            Hop(address=ipaddress.ip_address('192.0.2.1'), lih=7), TimeValues(refresh_period=30000),
            SENDER_TEMPLATE[4:], bytes(8),
        ])
        self.assertEqual(type(packet.payload).__name__, 'NoPayload')
        self._assert_rebuilds(packet)

    def test_each_c_type_reads_its_address_family(self) -> None:
        """RFC 2205 appendix A.1 and A.2: C-Type 1 is of IPv4, and 2 of IPv6."""
        from pcapkit.protocols.application.rsvp.data import Hop, Session

        address = ipaddress.ip_address('2001:db8::1')
        packet = self._parse(rsvp(2, obj(1, 2, address.packed + bytes((6, 0xFE)) + struct.pack('!H', 80)),
                                  obj(3, 2, address.packed + struct.pack('!I', 1))))
        self.assertEqual([item.contents for item in packet.info.body], [
            Session(address=address, protocol=6, police=False, reserved=0x7F, port=80), Hop(address=address, lih=1),
        ])
        self._assert_rebuilds(packet)

    def test_each_message_type_of_rfc_2205_reads_its_objects(self) -> None:
        """RFC 2205 section 3.1: types 1 to 7 are of objects; any other body is kept as its octets."""
        from pcapkit.const.rsvp.class_num import ClassNum

        for type_ in range(256):
            with self.subTest(type=type_), collect_protocol_warnings() as messages:
                body = self._parse(rsvp(type_, TIME_VALUES)).info.body
                if 1 <= type_ <= 7:
                    self.assertEqual([item.class_num for item in body], [ClassNum.TIME_VALUES])
                else:
                    self.assertEqual(body, TIME_VALUES)
                self._assert_rebuilds(self._parse(rsvp(type_, TIME_VALUES)))
            self.assertEqual(messages, [])

    def test_another_class_or_c_type_keeps_its_contents_as_octets(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.const.rsvp.session_c_type import SessionCType

        cases = (
            (obj(1, 7, bytes(12)), ClassNum.SESSION, SessionCType.LSP_Tunnel_IPv4),  # RFC 3209 section 4.6.1.1
            (obj(1, 99, bytes(4)), ClassNum.SESSION, SessionCType.get(99)),
            (obj(3, 3, bytes(12)), ClassNum.RSVP_HOP, RSVPHopCType.IPv4_IF_ID_RSVP_HOP),  # RFC 3473 section 8.1.1
            (obj(5, 2, bytes(4)), ClassNum.TIME_VALUES, 2),
            (obj(0, 0, bytes(8)), ClassNum.NULL, 0),
            (obj(200, 3, b'\x01\x02\x03\x04'), ClassNum.get(200), 3),
        )
        for raw, class_num, c_type in cases:
            with self.subTest(object=raw.hex()), collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(1, raw))
                item = packet.info.body[0]
                self.assertEqual((item.class_num, item.c_type, int(item.c_type), item.contents),
                                 (class_num, c_type, raw[3], raw[4:]))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])
        # NOTE: A class IANA keeps no C-Type registry for reads its C-Type as an int.
        self.assertIs(type(self._parse(rsvp(1, obj(0, 1))).info.body[0].c_type), int)

    def test_octets_past_the_rsvp_length_are_the_next_layer(self) -> None:
        packet = self._parse(PATH + b'\xde\xad')
        self.assertEqual((packet.length, packet.info.length), (len(PATH), len(PATH)))
        self.assertEqual((type(packet.payload).__name__, packet.payload.data), ('Raw', b'\xde\xad'))
        self._assert_rebuilds(packet)

    def test_a_cut_is_refused(self) -> None:
        """A cut leaves no RSVP Length's worth of objects to read, in the header or past it."""
        from pcapkit.utilities.exceptions import ProtocolError

        for size in range(len(PATH)):
            message = (f'RSVP: invalid format: {size} octet(s) for the header' if size < 8 else
                       f'RSVP: length {len(PATH)} past the {size} octet(s) on the wire')
            with self.subTest(size=size), self.assertRaises(ProtocolError) as context:
                self._parse(PATH[:size])
            self.assertEqual(str(context.exception), message)

    ##########################################################################
    # The checksum.
    ##########################################################################

    def test_the_checksum_is_verified(self) -> None:
        """RFC 2205 section 3.1.1: the sum covers the message, and all zeros means none was sent."""
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        good = checksummed(PATH)
        bad = good[:2] + bytes((good[2] ^ 0xFF, good[3])) + good[4:]
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True):
            for data, status in ((good, ChecksumStatus.VALID), (PATH, ChecksumStatus.NOT_COMPUTED)):
                with self.subTest(status=status), warnings.catch_warnings():
                    warnings.simplefilter('error', ChecksumWarning)
                    self.assertEqual(self._parse(data + b'\xff').info.checksum_status, status)
            with self.assertWarnsRegex(ChecksumWarning, rf'^RSVP: checksum 0x{bad[2:4].hex()} is wrong; '
                                                        rf'0x{good[2:4].hex()} expected$'):
                self.assertEqual(self._parse(bad).info.checksum_status, ChecksumStatus.INVALID)
        self.assertNotIn('checksum_status', self._parse(good).info)

    def test_the_checksum_is_computed_never_as_zeros(self) -> None:
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities import config

        objects = [{'class_num': 12, 'c_type': 2, 'contents': b'\xe3\xe4\x00\x00'}]
        self.assertEqual(checksummed(rsvp(1, obj(12, 2, b'\xe3\xe4\x00\x00')))[2:4], bytes(2))
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', True):
            self.assertEqual(RSVP.from_fields(ttl=63, body=self._fields(PATH)).data, checksummed(PATH))
            # NOTE: A sum of zeros goes as ones, as zeros would say no checksum was sent.
            self.assertEqual(RSVP.from_fields(body=objects).data[2:4], b'\xff\xff')
            self.assertEqual(RSVP.from_fields(checksum=b'\x12\x34').data[2:4], b'\x12\x34')
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            self.assertEqual(RSVP.from_fields(body=objects).data[2:4], bytes(2))

    def _fields(self, message: bytes) -> 'list[dict]':
        """The objects of ``message``, each as the fields :meth:`RSVP.make` takes."""
        return [dict(item) for item in self._parse(message).info.body]

    ##########################################################################
    # The registries.
    ##########################################################################

    def test_a_registered_message_and_object_read_and_build(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.foundation.registry.protocols.application import register_rsvp_message, register_rsvp_object
        from pcapkit.protocols.application.rsvp.data import TimeValues
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        # A Hello (RFC 3209 section 5.1) read as objects, once registered.
        hello = MessageType.Hello
        self.assertNotIn(hello, RSVP.__message__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_rsvp_message(hello, 'objects')
                RSVP.register_message(hello, 'objects')
            packet = self._parse(rsvp(20, TIME_VALUES))
            self.assertEqual(packet.info.body[0].contents, TimeValues(refresh_period=30000))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP message .+ already registered, overwriting$'):
                RSVP.register_message(hello, 'unknown')
        finally:
            RSVP.__message__.pop(hello, None)
        self.assertEqual(self._parse(rsvp(20, TIME_VALUES)).info.body, TIME_VALUES)

        # TIME_VALUES read by a pair of callables, and restored.
        def parser(class_num, c_type, data):  # type: ignore[no-untyped-def]
            return TimeValues(refresh_period=int.from_bytes(data, 'little'))

        def constructor(class_num, c_type, data):  # type: ignore[no-untyped-def]
            return data['refresh_period'].to_bytes(4, 'little')

        code = ClassNum.TIME_VALUES
        try:
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP object .+ already registered, overwriting$'):
                register_rsvp_object(code, (parser, constructor))
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                RSVP.register_object(code, (parser, constructor))
            packet = self._parse(rsvp(1, TIME_VALUES))
            self.assertEqual(packet.info.body[0].contents, TimeValues(refresh_period=0x30750000))
            self.assertEqual(RSVP.from_fields(checksum=bytes(2), body=[
                {'class_num': 5, 'contents': {'refresh_period': 0x30750000}}]).data, rsvp(1, TIME_VALUES))
            self._assert_rebuilds(packet)
            with self.assertWarns(RegistryWarning):
                RSVP.register_object(code, 'time_values')
        finally:
            RSVP.__object__[code] = 'time_values'

        # A class with no entry registers silently.
        self.assertNotIn(ClassNum.SCOPE, RSVP.__object__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_rsvp_object(ClassNum.SCOPE, 'unknown')
            self.assertEqual(RSVP.__object__[ClassNum.SCOPE], 'unknown')
        finally:
            RSVP.__object__.pop(ClassNum.SCOPE, None)

        with self.assertRaises(RegistryError):
            register_rsvp_message(ClassNum.SESSION, 'objects')  # type: ignore[arg-type]
        with self.assertRaises(RegistryError):
            register_rsvp_object(1, 'session')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'^method must be a valid RSVP message parser function$'):
            register_rsvp_message(hello, 'bogus')
        with self.assertRaisesRegex(RegistryError, r'^method must be a valid RSVP object parser function$'):
            register_rsvp_object(code, 'bogus')
        try:
            RSVP.__message__[hello] = 'bogus'
            with self.assertRaisesRegex(ProtocolError, r"^RSVP: no message methods named 'bogus'$"):
                RSVP.from_fields(type=hello)
        finally:
            RSVP.__message__.pop(hello, None)

    ##########################################################################
    # The rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, packet, message, unset, wireshark, scapy in RULES:
            for value in VALUES:
                outcome = {'wireshark': wireshark, 'scapy': scapy}.get(value, unset)  # type: ignore[arg-type]
                expected = [] if outcome == 'accept' else [f'RSVP: {message}']
                with self.subTest(case=label, mimic=value), mimic(value):
                    if outcome == 'refuse':
                        with self.assertRaises(ProtocolError) as context:
                            self._parse(packet)
                        self.assertEqual(str(context.exception), f'RSVP: {message}')
                        continue
                    with collect_protocol_warnings() as parsed:
                        layer = self._parse(packet)
                    self.assertEqual(parsed, expected)
                    with collect_protocol_warnings() as rebuilt:
                        again = RSVP.from_data(layer.info)
                    self.assertEqual((again.data, rebuilt), (packet, expected))
                    fields = RSVP._make_data(layer.info)  # pylint: disable=protected-access
                    if outcome == 'accept':
                        with collect_protocol_warnings() as made:
                            self.assertEqual(RSVP.from_fields(**fields).data, packet)
                        self.assertEqual(made, [])
                    else:
                        with self.assertRaises(ProtocolError) as context:
                            RSVP.from_fields(**fields)
                        self.assertEqual(str(context.exception), f'RSVP: {message}')

    def test_contents_breaking_their_format_are_kept_as_octets(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum

        with collect_protocol_warnings():
            packet = self._parse(rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES))
        self.assertEqual([item.class_num for item in packet.info.body], [ClassNum.RSVP_HOP, ClassNum.TIME_VALUES])
        self.assertEqual(packet.info.body[0].contents, bytes((192, 0, 2, 1)))

    def test_a_refused_message_is_quiet_under_ip(self) -> None:
        """Unset refuses each, and IP keeps it as Raw, quietly (#2588); ``wireshark`` reads a Vers 2."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for packet, error in ((rsvp(1, SESSION, version=2), 'unsupported version: 2'),
                              (rsvp(1, obj(3, 1, length=2)), 'invalid object length at octet 8'),
                              (PATH[:20], f'length {len(PATH)} past the 20 octet(s) on the wire')):
            datagram = ipv4(packet)
            with self.subTest(packet=packet.hex()), self.assertNoLogs('pcapkit', level='DEBUG'), \
                    collect_protocol_warnings() as messages:
                layer = IPv4(datagram, len(datagram))
                self.assertEqual((type(layer.payload).__name__, layer.payload.data), ('Raw', packet))
                self.assertEqual(layer.payload.info.error, f'RSVP: {error}')
            self.assertEqual(messages, [])
        with mimic('wireshark'):
            self.assertEqual(type(IPv4(ipv4(rsvp(1, SESSION, version=2))).payload).__name__, 'RSVP')

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.protocols.application.rsvp.data import Hop, TimeValues
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        address = ipaddress.ip_address('2001:db8::1')
        cases = (
            ({'type': MessageType.Path, 'ttl': 63, 'body': [
                {'class_num': ClassNum.SESSION,
                 'contents': {'address': '198.51.100.1', 'protocol': TransType.UDP, 'police': True, 'port': 5004}},
                {'class_num': 3, 'c_type': RSVPHopCType.IPv4,
                 'contents': {'address': ipaddress.ip_address('192.0.2.1'), 'lih': 7}},
                {'class_num': 5, 'contents': TimeValues(refresh_period=30000)},
                {'class_num': 11, 'contents': SENDER_TEMPLATE[4:]},
                {'class_num': 12, 'c_type': 2, 'contents': bytes(8), 'length': 12},
            ]}, PATH),
            ({'type': 2, 'body': [
                {'class_num': 1, 'c_type': 2, 'contents': {'address': address, 'protocol': 6, 'reserved': 1,
                                                           'port': 80}},
                {'class_num': 3, 'c_type': 2, 'contents': Hop(address=address, lih=0)},
            ]}, rsvp(2, obj(1, 2, address.packed + bytes((6, 2)) + struct.pack('!H', 80)), obj(3, 2, address.packed
                                                                                               + bytes(4)))),
            ({'type': 20, 'flags': 1, 'reserved': 255, 'body': TIME_VALUES}, rsvp(20, TIME_VALUES, flags=1,
                                                                                 reserved=255)),
            ({'type': 5}, rsvp(5)),
        )
        for kwargs, octets in cases:
            with self.subTest(octets=octets.hex()), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(checksum=bytes(2), **kwargs)
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(RSVP.from_data(self._parse(made.data).info)), octets)
            self.assertEqual(messages, [])

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, UnexpectedKeyword

        session = {'address': '198.51.100.1', 'protocol': 17}
        cases = (
            ({'type': 'Path'}, r"^RSVP: invalid type: 'Path'$"),
            ({'type': 256}, r'^RSVP: invalid type: 256$'),
            ({'version': 16}, r'^RSVP: invalid version: 16$'),
            ({'flags': 16}, r'^RSVP: invalid flags: 16$'),
            ({'ttl': 256}, r'^RSVP: invalid ttl: 256$'),
            ({'reserved': 256}, r'^RSVP: invalid reserved: 256$'),
            ({'checksum': b'\x00'}, r'^RSVP: invalid checksum: must be 2 octets'),
            ({'total_length': 12}, r'^RSVP: length 12 is not the 8 octet\(s\) of the message$'),
            ({'total_length': 4, 'body': TIME_VALUES}, r'^RSVP: length 4 is not the 16 octet\(s\) of the message$'),
            ({'type': 20, 'body': [{'class_num': 1}]}, r"^RSVP: \[Type 20\] invalid body: \[\{'class_num': 1\}\]$"),
            ({'body': ['x']}, r"^RSVP: invalid object: 'x'$"),
            ({'body': [{'contents': b''}]}, r"^RSVP: invalid object: \{'contents': b''\}$"),
            ({'body': [{'class_num': 'SESSION'}]}, r"^RSVP: invalid class_num: 'SESSION'$"),
            ({'body': [{'class_num': 256}]}, r'^RSVP: invalid class_num: 256$'),
            ({'body': [{'class_num': 1, 'c_type': 'IPv4'}]}, r"^RSVP: invalid \[Class-Num 1\] c_type: 'IPv4'$"),
            ({'body': [{'class_num': 200, 'c_type': 256}]}, r'^RSVP: invalid \[Class-Num 200\] c_type: 256$'),
            ({'body': [{'class_num': 1, 'contents': 'x'}]}, r"^RSVP: \[Class-Num 1\] invalid contents: 'x'$"),
            ({'body': [{'class_num': 1, 'contents': b'', 'length': 8}]},
             r'^RSVP: \[Class-Num 1\] invalid length: 8, where the object is 4 octets$'),
            ({'body': [{'class_num': 12, 'c_type': 2, 'contents': {'x': 1}}]},
             r"^RSVP: \[Class-Num 12\] has no format for contents \{'x': 1\}$"),
            ({'body': [{'class_num': 1, 'c_type': 3, 'contents': session}]},
             r'^RSVP: \[Class-Num 1\] no format for C-Type 3$'),
            ({'body': [{'class_num': 3, 'c_type': 5, 'contents': {}}]}, r'^RSVP: \[Class-Num 3\] no format for C-Type 5$'),
            ({'body': [{'class_num': 5, 'c_type': 2, 'contents': {}}]}, r'^RSVP: \[Class-Num 5\] no format for C-Type 2$'),
            ({'body': [{'class_num': 1, 'contents': {**session, 'port': 65536}}]},
             r'^RSVP: invalid \[Class-Num 1\] port: 65536$'),
            ({'body': [{'class_num': 1, 'contents': {**session, 'police': 2}}]},
             r'^RSVP: invalid \[Class-Num 1\] police: 2$'),
            ({'body': [{'class_num': 1, 'contents': {**session, 'reserved': 128}}]},
             r'^RSVP: invalid \[Class-Num 1\] reserved: 128$'),
            ({'body': [{'class_num': 1, 'contents': {**session, 'protocol': 'UDP'}}]},
             r"^RSVP: invalid \[Class-Num 1\] protocol: 'UDP'$"),
            ({'body': [{'class_num': 3, 'contents': {'address': '192.0.2.1', 'lih': 1 << 32}}]},
             r'^RSVP: invalid \[Class-Num 3\] lih: 4294967296$'),
            ({'body': [{'class_num': 5, 'contents': {'refresh_period': 1 << 32}}]},
             r'^RSVP: invalid \[Class-Num 5\] refresh_period: 4294967296$'),
            ({'body': [{'class_num': 1, 'contents': {'protocol': 17}}]},
             r'^RSVP: \[Class-Num 1\] zero DestAddress or Protocol Id$'),
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ProtocolError, message):
                RSVP.from_fields(**kwargs)
        with self.assertRaisesRegex(FieldValueError, r"^RSVP: \[Class-Num 1\] address: Expected 4 octets in "):
            RSVP.from_fields(body=[{'class_num': 1, 'contents': {'address': '2001:db8::1', 'protocol': 17}}])
        with self.assertRaisesRegex(FieldValueError, r'^RSVP: \[Class-Num 3\] address: must not be a bool'):
            RSVP.from_fields(body=[{'class_num': 3, 'contents': {'address': True}}])
        for item in ({'class_num': 1, 'contents': {**session, 'x': 1}}, {'class_num': 1, 'contents': b'', 'x': 1}):
            with self.subTest(item=item), self.assertRaisesRegex(UnexpectedKeyword, r"^RSVP: \[Class-Num 1\] "
                                                                                    r"unexpected keyword\(s\): 'x'$"):
                RSVP.from_fields(body=[item])

    ##########################################################################
    # Bindings.
    ##########################################################################

    def test_ip_protocol_46_carries_it(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        self.assertIs(RSVP.index_member(), TransType.RSVP)
        self.assertEqual(int(RSVP.index_member()), 46)
        for klass, datagram in ((IPv4, ipv4(PATH)), (IPv6, ipv6(PATH))):
            with self.subTest(over=klass.__name__):
                layer = klass(datagram, len(datagram))
                self.assertEqual(str(layer.protochain), f'{klass.__name__}:RSVP')
                self.assertEqual(layer.payload.info.body[2].contents.refresh_period, 30000)

    def test_the_package_exports_its_schema_and_data(self) -> None:
        from pcapkit.protocols.application import rsvp as package
        from pcapkit.protocols.application.rsvp import data, schema

        self.assertEqual(package.__all__, ['RSVP'])
        self.assertIs(package.Schema_RSVP, schema.RSVP)
        for name in data.__all__:
            with self.subTest(name=name):
                self.assertIs(getattr(package, f'Data_{name}'), getattr(data, name))


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads each rule's message as its ``RSVP``, with no log, as the ``scapy`` rows have it."""

    def setUp(self) -> None:
        logger = logging.getLogger('scapy')
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.ERROR)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.contrib import rsvp as contrib  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def layers(packet: bytes) -> 'list[str]':
        """The names of the layers Scapy reads ``packet`` over IPv4 as."""
        from scapy.layers.inet import IP

        layer, names = IP(ipv4(packet)).payload, []
        while type(layer).__name__ != 'NoPayload':
            names.append(type(layer).__name__)
            layer = layer.payload
        return names

    def test_scapy_reads_each_rule(self) -> None:
        for label, packet, *_ in RULES:
            with self.subTest(case=label), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(packet)[0], 'RSVP')

    def test_scapy_reads_objects_past_the_rsvp_length(self) -> None:
        self.assertEqual(self.layers(rsvp(1, TIME_VALUES, length=4)), ['RSVP', 'RSVP_Object', 'RSVP_Time'])

    def test_scapy_keeps_a_session_of_c_type_1_or_2_as_raw(self) -> None:
        for raw in (SESSION, obj(1, 2, bytes(20))):
            with self.subTest(c_type=raw[3]):
                self.assertEqual(self.layers(rsvp(1, raw, TIME_VALUES)), ['RSVP', 'RSVP_Object', 'Raw'])

    def test_scapy_reads_a_hop_whatever_its_length(self) -> None:
        """Its LIH comes out of the header of the object after it."""
        from scapy.layers.inet import IP

        hop = IP(ipv4(rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES)))['RSVP_HOP']
        self.assertEqual((hop.neighbor, hop.inface), ('192.0.2.1', int.from_bytes(TIME_VALUES[:4], 'big')))

    def test_scapy_binds_ipv4_alone(self) -> None:
        from scapy.contrib.rsvp import RSVP as Scapy_RSVP
        from scapy.layers.inet6 import IPv6

        self.assertNotIsInstance(IPv6(ipv6(PATH)).payload, Scapy_RSVP)


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDPKTTests(unittest.TestCase):
    """DPKT keeps the payload of IP protocol 46 as octets, as the ``dpkt`` rows have it."""

    def test_dpkt_reads_no_rsvp(self) -> None:
        from dpkt.ip import IP
        from dpkt.ip6 import IP6

        self.assertEqual((IP(ipv4(PATH)).data, IP6(ipv6(PATH)).data), (PATH, PATH))


if __name__ == '__main__':
    unittest.main()
