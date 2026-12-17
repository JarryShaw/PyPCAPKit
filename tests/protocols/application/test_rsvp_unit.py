# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP messages at IP protocol 46, and the objects they carry.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` reads the :rfc:`2205` common
header and the objects of each Message Type the RFC gives a body of objects, each C-Type
as the member of its class's IANA registry, and the contents by the format registered
for their class, if any. A rule broken warns on a parse and a rebuild and is refused on
a fresh construction, and each value of ``PCAPKIT_MIMIC`` follows its engine as the
page's *Mimic Mode* rows say, which :class:`TheInstalledScapyTests` checks against
Scapy 2.8.0 itself. A capture cut inside the body is the short read's, on its own and in
a frame :func:`pcapkit.extract` reads, and so is one inside an object. Every octet
string here is built by hand, and every message rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import importlib
import io
import ipaddress
import itertools
import logging
import re
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings, mimic,
                            skip_unless_pinned)
from tests._tiers import ROOT
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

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


def frames(message: bytes) -> 'dict[str, bytes]':
    """An Ethernet frame carrying ``message`` over each IP layer, by the layer's name."""
    return {'IPv4': wire.ethernet(ipv4(message), 0x0800), 'IPv6': wire.ethernet(ipv6(message), 0x86DD)}


def extract(frame: bytes, size: int):  # type: ignore[no-untyped-def]
    """The first frame :func:`pcapkit.extract` reads of ``frame``, the capture cut after ``size`` octets."""
    import pcapkit

    capture = (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
               + struct.pack('<IIII', 1, 0, size, len(frame)) + frame[:size])
    return pcapkit.extract(fin=io.BytesIO(capture)).frame[0]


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
#: A STYLE of the FF style (RFC 2205 appendix A.7), for the format :meth:`TestRSVP._style_format` registers.
STYLE = obj(8, 1, bytes((0, 0, 0, 0b01010)))

#: A message breaking each rule, what its parse refuses or warns, and what the unset
#: mimic, Wireshark and Scapy do with it: ``refuse`` refused, ``warn`` warned of on a
#: parse and a rebuild and refused on a construction, and ``accept`` read and built
#: silently. DPKT, which reads no RSVP, is as unset everywhere.
RULES = (
    ('Vers 2', rsvp(1, SESSION, version=2), 'unsupported version: 2', 'refuse', 'accept', 'accept'),
    ('RSVP Length 4', rsvp(1, length=4), 'invalid length: 4', 'refuse', 'accept', 'refuse'),
    ('object Length 2', rsvp(1, obj(3, 1, length=2), TIME_VALUES), 'invalid object length at octet 8',
     'refuse', 'refuse', 'refuse'),
    ('object past the RSVP Length', rsvp(1, obj(5, 1, bytes(4), length=12)), 'invalid object length at octet 8',
     'refuse', 'refuse', 'refuse'),
    ('object Length 10', rsvp(1, obj(12, 2, bytes(6))), '[Class-Num 12] invalid length: 10, not a multiple of 4',
     'warn', 'accept', 'accept'),
)
#: A message 8 octets short of its RSVP Length, which a datagram holding it whole overruns.
OVERRUN = rsvp(1, SESSION, length=28)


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

    @staticmethod
    def _style_format():  # type: ignore[no-untyped-def]
        """A STYLE format (RFC 2205 appendix A.7) to register: its data model, parser and constructor."""
        from pcapkit.corekit.infoclass import info_final
        from pcapkit.protocols.application.rsvp.data import ObjectContents
        from pcapkit.utilities.exceptions import ProtocolError

        @info_final
        class Style(ObjectContents):
            """STYLE contents: the Flags and the Option Vector."""

            flags: int
            option_vector: int

        def parser(class_num, c_type, data):  # type: ignore[no-untyped-def]
            if len(data) != 4:
                raise ProtocolError(f'RSVP: [Class-Num {int(class_num)}] invalid length: {4 + len(data)}')
            return Style(flags=data[0], option_vector=int.from_bytes(data[1:], 'big'))

        def constructor(class_num, c_type, data):  # type: ignore[no-untyped-def]
            return bytes((data['flags'],)) + data['option_vector'].to_bytes(3, 'big')

        return Style, parser, constructor

    ##########################################################################
    # The message.
    ##########################################################################

    def test_a_path_message_reads_each_object(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.const.rsvp.sender_template_c_type import SenderTemplateCType
        from pcapkit.const.rsvp.sender_tspec_c_type import SenderTspecCType
        from pcapkit.const.rsvp.session_c_type import SessionCType
        from pcapkit.const.rsvp.time_values_c_type import TimeValuesCType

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
            (12, ClassNum.SENDER_TEMPLATE, SenderTemplateCType.IPv4),
            (12, ClassNum.SENDER_TSPEC, SenderTspecCType.Int_serv),
        ])
        self.assertEqual([item.contents for item in info.body], [
            SESSION[4:], HOP[4:], TIME_VALUES[4:], SENDER_TEMPLATE[4:], bytes(8),
        ])
        self.assertEqual(type(packet.payload).__name__, 'NoPayload')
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

    def test_a_class_or_c_type_of_no_format_keeps_its_contents_as_octets(self) -> None:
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

    def test_a_cut_inside_the_header_is_refused(self) -> None:
        """A cut there leaves no RSVP Length to read the message by."""
        from pcapkit.utilities.exceptions import ProtocolError

        for size in range(8):
            with self.subTest(size=size), self.assertRaises(ProtocolError) as context:
                self._parse(PATH[:size])
            self.assertEqual(str(context.exception), f'RSVP: invalid format: {size} octet(s) for the header')

    def _cut_body(self, message: bytes, size: int) -> 'tuple[Any, ...]':
        """The body of ``message`` cut after ``size`` octets: each object before the cut, then the one it ends in."""
        from pcapkit.protocols.application.rsvp.data import Object

        body, offset = [], 8  # type: list[Any], int
        for item in self._parse(message).info.body:
            if offset + item.length <= size:
                body.append(item)
            elif offset + 4 <= size:
                body.append(Object(length=item.length, class_num=item.class_num, c_type=item.c_type,
                                   contents=message[offset + 4:size]))
            elif offset < size:
                body.append(message[offset:size])
            offset += item.length
        return tuple(body)

    def test_a_cut_inside_the_body_reads_the_octets_captured(self) -> None:
        """On its own the data ends at a cut (#2880): the objects before it, and the one it ends inside, read short."""
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        message = checksummed(PATH)
        for size, value in itertools.product(range(8, len(message)), VALUES):
            with self.subTest(size=size, mimic=value), mimic(value), \
                    mock.patch.object(config, 'CHECKSUM_VERIFY', True), collect_protocol_warnings() as messages:
                packet = self._parse(message[:size])
                info = packet.info
                self.assertEqual((info.length, info.body, info.get('__short_read__'), info.checksum_status),
                                 (len(message), self._cut_body(message, size), ('body', size - 8),
                                  ChecksumStatus.TRUNCATED))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_a_frame_cut_inside_the_message(self) -> None:
        """A capture cut inside the header keeps the datagram as Raw, quietly; inside the body, it reads short."""
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config

        message = checksummed(PATH)
        for over, frame in frames(message).items():
            start = len(frame) - len(message)
            for size, value in itertools.product(range(1, len(message)), VALUES):
                with self.subTest(over=over, size=size, mimic=value), mimic(value), \
                        mock.patch.object(config, 'CHECKSUM_VERIFY', True), collect_protocol_warnings() as messages:
                    payload = extract(frame, start + size)[over].payload
                    if size < 8:
                        error = f'RSVP: invalid format: {size} octet(s) for the header'
                        self.assertEqual((type(payload).__name__, payload.data, payload.info.error),
                                         ('Raw', message[:size], error))
                        continue
                    info = payload.info
                    self.assertEqual((type(payload).__name__, info.body, info.get('__short_read__'),
                                      info.checksum_status),
                                     ('RSVP', self._cut_body(message, size), ('body', size - 8),
                                      ChecksumStatus.TRUNCATED))
                    self._assert_rebuilds(payload)
                self.assertEqual(messages, [])

    def test_a_frame_no_layer_bounds_counts_its_cut(self) -> None:
        """Behind an IPv4 Total Length of 0 only the frame's lengths tell a cut from an overrun (#2689)."""
        def frame(message: bytes) -> bytes:
            datagram = ipv4(message)
            return wire.ethernet(datagram[:2] + bytes(2) + datagram[4:], 0x0800)

        # NOTE: IPv4 reports the Total Length; the schema's warning of the body past the octets
        # captured, the length IPv4 hands on, is no ProtocolWarning.
        tso = "IPv4: Total Length 0 is read as TCP segmentation offload's, so the rest of the data is its payload"
        whole, overrun = frame(PATH), frame(OVERRUN)
        for size in range(8, len(PATH)):
            with self.subTest(size=size):
                with collect_protocol_warnings() as messages:
                    payload = extract(whole, len(whole) - len(PATH) + size)['IPv4'].payload
                self.assertEqual((type(payload).__name__, payload.info.get('__short_read__'), messages),
                                 ('RSVP', ('body', size - 8), [tso]))
                self._assert_rebuilds(payload)
        with collect_protocol_warnings() as messages:
            payload = extract(overrun, len(overrun))['IPv4'].payload
        self.assertEqual((type(payload).__name__, payload.info.error, messages),
                         ('Raw', 'RSVP: length 28 past the 20 octet(s) on the wire', [tso]))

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

    def test_a_registered_message_reads_and_builds(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.foundation.registry.protocols.application import register_rsvp_message
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        def parser(type_, data):  # type: ignore[no-untyped-def]  # pylint: disable=unused-argument
            return tuple(int.from_bytes(data[offset:offset + 4], 'big') for offset in range(0, len(data), 4))

        def constructor(type_, data):  # type: ignore[no-untyped-def]  # pylint: disable=unused-argument
            return b''.join(word.to_bytes(4, 'big') for word in data)

        # A Hello (RFC 3209 section 5.1) read as 32-bit words by a pair of callables, once registered.
        hello = MessageType.Hello
        self.assertNotIn(hello, RSVP.__message__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_rsvp_message(hello, (parser, constructor))
                RSVP.register_message(hello, (parser, constructor))
            packet = self._parse(rsvp(20, TIME_VALUES))
            self.assertEqual(packet.info.body, (0x00080501, 30000))
            self.assertEqual(RSVP.from_fields(type=hello, checksum=bytes(2), body=(0x00080501, 30000)).data,
                             rsvp(20, TIME_VALUES))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP message .+ already registered, overwriting$'):
                RSVP.register_message(hello, 'unknown')
        finally:
            RSVP.__message__.pop(hello, None)
        self.assertEqual(self._parse(rsvp(20, TIME_VALUES)).info.body, TIME_VALUES)

        with self.assertRaises(RegistryError):
            register_rsvp_message(ClassNum.SESSION, 'unknown')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'^method must be a valid RSVP message parser function$'):
            register_rsvp_message(hello, 'bogus')
        try:
            RSVP.__message__[hello] = 'bogus'
            with self.assertRaisesRegex(ProtocolError, r"^RSVP: no message methods named 'bogus'$"):
                RSVP.from_fields(type=hello)
        finally:
            RSVP.__message__.pop(hello, None)

    def test_a_message_override_restores_the_shipped_entry(self) -> None:
        """A Path read by a pair of callables reads its objects again once the shipped entry is handed back."""
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.foundation.registry.protocols.application import register_rsvp_message
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.warnings import RegistryWarning

        def parser(type_, data):  # type: ignore[no-untyped-def]  # pylint: disable=unused-argument
            return tuple(data)

        def constructor(type_, data):  # type: ignore[no-untyped-def]  # pylint: disable=unused-argument
            return bytes(data)

        path, shipped, objects = MessageType.Path, dict(RSVP.__message__), self._parse(PATH).info.body
        try:
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP message .+ already registered, overwriting$'):
                register_rsvp_message(path, (parser, constructor))
            packet = self._parse(PATH)
            self.assertEqual(packet.info.body, tuple(PATH[8:]))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP message .+ already registered, overwriting$'):
                register_rsvp_message(path, shipped[path])
            self.assertIs(RSVP.__message__[path], shipped[path])
            self.assertEqual(dict(RSVP.__message__), shipped)
            self.assertEqual(self._parse(PATH).info.body, objects)
        finally:
            RSVP.__message__.clear()
            RSVP.__message__.update(shipped)

    def test_a_registered_object_reads_and_builds(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.foundation.registry.protocols.application import register_rsvp_object
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        # A Hello (RFC 3209 section 5.1) read as objects, once registered.
        hello = MessageType.Hello
        try:
            RSVP.register_message(hello, 'objects')
            packet = self._parse(rsvp(20, STYLE))
            self.assertEqual([(item.class_num, item.contents) for item in packet.info.body],
                             [(ClassNum.STYLE, STYLE[4:])])
            self._assert_rebuilds(packet)
        finally:
            RSVP.__message__.pop(hello, None)

        # STYLE read by a pair of callables, once registered.
        style, parser, constructor = self._style_format()
        code = ClassNum.STYLE
        self.assertNotIn(code, RSVP.__object__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_rsvp_object(code, (parser, constructor))
                RSVP.register_object(code, (parser, constructor))
            packet = self._parse(rsvp(1, STYLE))
            self.assertEqual(packet.info.body[0].contents, style(flags=0, option_vector=0b01010))
            self.assertEqual(RSVP.from_fields(checksum=bytes(2), body=[
                {'class_num': 8, 'contents': {'flags': 0, 'option_vector': 0b01010}}]).data, rsvp(1, STYLE))
            self._assert_rebuilds(packet)
            # NOTE: Contents a cut ends inside are short of the format, which reads none of them.
            with collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(1, STYLE)[:14])
            self.assertEqual((packet.info.body[0].contents, messages), (STYLE[4:6], []))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP object .+ already registered, overwriting$'):
                RSVP.register_object(code, 'unknown')
        finally:
            RSVP.__object__.pop(code, None)
        self.assertEqual(self._parse(rsvp(1, STYLE)).info.body[0].contents, STYLE[4:])

        with self.assertRaises(RegistryError):
            register_rsvp_object(8, 'unknown')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'^method must be a valid RSVP object parser function$'):
            register_rsvp_object(code, 'bogus')

    def test_each_class_reads_the_registry_titled_with_it(self) -> None:
        """Each class's C-Types resolve by the registry IANA titles with that class."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.protocol import _C_TYPES

        # The class a C-Type registry's title names, as its generated class docstring repeats it.
        title = re.compile(r'^    """\[(?P<name>\w+)\] RSVP Class Types or C-Types - (?P<code>\d+) \w+"""$',
                           re.MULTILINE)
        titled = {}  # type: dict[Any, Any]
        for path in sorted((ROOT / 'pcapkit' / 'const' / 'rsvp').glob('*.py')):
            match = title.search(path.read_text(encoding='utf-8'))
            if match is not None:
                module = importlib.import_module(f'pcapkit.const.rsvp.{path.stem}')
                titled[ClassNum(int(match['code']))] = getattr(module, match['name'])
        self.assertGreater(len(titled), 0)
        self.assertEqual({code: registry.klass for code, registry in _C_TYPES.items()}, titled)

    ##########################################################################
    # The rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        for rule in RULES:
            self._assert_rule(*rule)

    def _assert_rule(self, label: str, packet: bytes, message: str, unset: str, wireshark: str,
                     scapy: str) -> None:
        """``packet`` is refused, warned of or accepted under each mimic, as its row of :data:`RULES` says."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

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

    def test_contents_a_registered_format_refuses_are_kept_as_octets(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        style, parser, constructor = self._style_format()
        RSVP.register_object(ClassNum.STYLE, (parser, constructor))
        try:
            self._assert_rule('STYLE of 8 octets', rsvp(1, obj(8, 1, bytes(8))), '[Class-Num 8] invalid length: 12',
                              'warn', 'accept', 'accept')
            # NOTE: The objects after it are read on.
            with collect_protocol_warnings():
                packet = self._parse(rsvp(1, obj(8, 1, bytes(8)), STYLE))
            self.assertEqual([item.contents for item in packet.info.body],
                             [bytes(8), style(flags=0, option_vector=0b01010)])
        finally:
            RSVP.__object__.pop(ClassNum.STYLE, None)

    def test_a_cut_keeps_the_object_rules(self) -> None:
        """An object Length a cut leaves is checked as a whole object's is, and one it ends inside is not."""
        from pcapkit.utilities.exceptions import ProtocolError

        for message in (rsvp(1, obj(3, 1, length=2), TIME_VALUES), rsvp(1, obj(5, 1, bytes(4), length=12))):
            with self.subTest(message=message.hex()):
                with self.assertRaises(ProtocolError) as context:
                    self._parse(message[:10])
                self.assertEqual(str(context.exception), 'RSVP: invalid object length at octet 8')
                packet = self._parse(message[:9])
                self.assertEqual(packet.info.body, (message[8:9],))
                self._assert_rebuilds(packet)
        warning = 'RSVP: [Class-Num 12] invalid length: 10, not a multiple of 4'
        with collect_protocol_warnings() as parsed:
            packet = self._parse(rsvp(1, obj(12, 2, bytes(6)))[:14])
        with collect_protocol_warnings() as rebuilt:
            self._assert_rebuilds(packet)
        self.assertEqual((parsed, rebuilt), ([warning], [warning, warning]))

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

    def test_a_message_past_a_whole_datagram_is_refused(self) -> None:
        """Not cut, the datagram says the octets on the wire end before the RSVP Length, under every value."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for (klass, datagram), value in itertools.product(((IPv4, ipv4(OVERRUN)), (IPv6, ipv6(OVERRUN))), VALUES):
            with self.subTest(over=klass.__name__, mimic=value), mimic(value), \
                    self.assertNoLogs('pcapkit', level='DEBUG'), collect_protocol_warnings() as messages:
                payload = klass(datagram, len(datagram)).payload
                self.assertEqual((type(payload).__name__, payload.data, payload.info.error),
                                 ('Raw', OVERRUN, 'RSVP: length 28 past the 20 octet(s) on the wire'))
            self.assertEqual(messages, [])

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        cases = (
            ({'type': MessageType.Path, 'ttl': 63, 'body': [
                {'class_num': ClassNum.SESSION, 'contents': SESSION[4:]},
                {'class_num': 3, 'c_type': RSVPHopCType.IPv4, 'contents': HOP[4:]},
                {'class_num': 5, 'contents': TIME_VALUES[4:]},
                {'class_num': 11, 'contents': SENDER_TEMPLATE[4:]},
                {'class_num': 12, 'c_type': 2, 'contents': bytes(8), 'length': 12},
            ]}, PATH),
            ({'type': 20, 'flags': 1, 'reserved': 255, 'body': TIME_VALUES}, rsvp(20, TIME_VALUES, flags=1,
                                                                                 reserved=255)),
            ({'type': 5}, rsvp(5)),
            ({'type': 20}, rsvp(20)),
        )
        for kwargs, octets in cases:
            with self.subTest(octets=octets.hex()), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(checksum=bytes(2), **kwargs)
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(RSVP.from_data(self._parse(made.data).info)), octets)
            self.assertEqual(messages, [])

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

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
            ({'body': [b'\x00']}, r"^RSVP: invalid object: b'\\x00'$"),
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
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ProtocolError, message):
                RSVP.from_fields(**kwargs)
        with self.assertRaisesRegex(UnexpectedKeyword, r"^RSVP: \[Class-Num 1\] unexpected keyword\(s\): 'x'$"):
            RSVP.from_fields(body=[{'class_num': 1, 'contents': b'', 'x': 1}])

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
                self.assertEqual(bytes(layer.payload), PATH)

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
    def layers(packet: bytes, size: 'int | None' = None) -> 'list[str]':
        """The names of the layers Scapy reads ``packet`` over IPv4 as, cut after ``size`` octets if given."""
        from scapy.layers.inet import IP

        datagram = ipv4(packet)
        layer, names = IP(datagram if size is None else datagram[:20 + size]).payload, []
        while type(layer).__name__ != 'NoPayload':
            names.append(type(layer).__name__)
            layer = layer.payload
        return names

    def test_scapy_reads_each_rule(self) -> None:
        for label, packet, *_ in RULES:
            with self.subTest(case=label), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(packet)[0], 'RSVP')

    def test_scapy_reads_the_octets_there_are(self) -> None:
        """A message past its datagram, and one cut inside its body; one cut inside its header is Raw."""
        for packet, size in ((OVERRUN, None), (PATH, 9), (PATH, 40)):
            with self.subTest(size=size), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(packet, size)[0], 'RSVP')
        self.assertEqual(self.layers(PATH, 4), ['Raw'])

    def test_scapy_reads_the_objects_to_a_cut(self) -> None:
        """Each object before the cut, then the header of the one it ends inside, if captured, and the rest as Raw."""
        objects = (HOP, TIME_VALUES, HOP)
        message = rsvp(1, *objects)
        for size in range(8, len(message)):
            expected, offset = ['RSVP'], 8
            for item in objects:
                if offset + len(item) <= size:
                    expected += ['RSVP_Object', {3: 'RSVP_HOP', 5: 'RSVP_Time'}[item[2]]]
                elif offset + 4 <= size:
                    expected += ['RSVP_Object'] + ['Raw'] * (offset + 4 < size)
                elif offset < size:
                    expected.append('Raw')
                offset += len(item)
            with self.subTest(size=size), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(message, size), expected)

    def test_scapy_reads_objects_past_the_rsvp_length(self) -> None:
        self.assertEqual(self.layers(rsvp(1, TIME_VALUES, length=4)), ['RSVP', 'RSVP_Object', 'RSVP_Time'])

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
