# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP messages at IP protocol 46, and the objects they carry.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` reads the :rfc:`2205` common
header and the objects of each Message Type the RFC gives a body of objects, each C-Type
as the member of its class's IANA registry, and the contents of a SESSION, RSVP_HOP,
TIME_VALUES, FILTER_SPEC or SENDER_TEMPLATE object, or of a class a format is registered
for. A rule broken warns on a parse and a rebuild and is refused on a fresh construction,
and each value of ``PCAPKIT_MIMIC`` follows its engine as the page's *Mimic Mode* rows
say, which :class:`TheInstalledScapyTests` checks against Scapy 2.8.0 itself. A capture
cut inside the body is the short read's, on its own and in a frame :func:`pcapkit.extract`
reads, and so is one inside an object, whose Length and C-Type are checked as a whole
object's. Wireshark refuses a short object of those where the first of its fields it reads
past the capture runs past the wire too, and reads it as unset where that field ends on
the wire, which :class:`TestShortObjectsUnderEachMimic` checks with each value set before
a fresh interpreter starts, as ``PCAPKIT_MIMIC`` is read at import. Under every value an
object is read by its C-Type, and contents of no format stay octets, short or not. Every
octet string here is built by hand, and every message rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import functools
import importlib
import io
import ipaddress
import itertools
import json
import logging
import os
import re
import struct
import subprocess  # nosec: B404
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings,
                            mimic, scale_timeout, skip_unless_pinned)
from tests._tiers import ROOT
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Optional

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
#: An IPv4 SENDER_TEMPLATE of 192.0.2.1 port 4000 (RFC 2205 appendix A.10).
SENDER_TEMPLATE = obj(11, 1, bytes((192, 0, 2, 1)) + bytes(2) + struct.pack('!H', 4000))
#: An Int-serv SENDER_TSPEC of a Token Bucket TSpec, the layout of RFC 2210 section 3.1.
SENDER_TSPEC = obj(12, 2, bytes.fromhex('00000007' '01000006' '7f000005')
                   + struct.pack('!fffII', 1000.0, 2000.0, float('inf'), 64, 1500))
#: A Path message (RFC 2205 section 3.1.3).
PATH = rsvp(1, SESSION, HOP, TIME_VALUES, SENDER_TEMPLATE, SENDER_TSPEC, ttl=63)
#: A NULL object (RFC 2205 section 3.1.2), which no format reads, laid out as a STYLE of the FF style
#: (RFC 2205 appendix A.7) for the format :meth:`TestRSVP._style_format` registers.
NULL = obj(0, 1, bytes((0, 0, 0, 0b01010)))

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
    ('object Length 10', rsvp(1, obj(17, 1, bytes(6))), '[Class-Num 17] invalid length: 10, not a multiple of 4',
     'warn', 'accept', 'accept'),
    ('SESSION of 4 octets', rsvp(1, obj(1, 1, bytes((198, 51, 100, 1)))), '[Class-Num 1] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('IPv6 SESSION of 8 octets', rsvp(1, obj(1, 2, bytes(8))), '[Class-Num 1] invalid length: 12',
     'warn', 'refuse', 'accept'),
    ('RSVP_HOP of 4 octets', rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES),
     '[Class-Num 3] invalid length: 8', 'warn', 'accept', 'accept'),
    ('TIME_VALUES of 8 octets', rsvp(1, obj(5, 1, bytes(8))), '[Class-Num 5] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('SESSION of DestAddress 0', rsvp(1, obj(1, 1, bytes(4) + bytes((17, 0)) + struct.pack('!H', 5004))),
     '[Class-Num 1] zero DestAddress or Protocol Id', 'warn', 'accept', 'accept'),
    ('SESSION of Protocol Id 0', rsvp(1, obj(1, 1, bytes((198, 51, 100, 1)) + bytes(4))),
     '[Class-Num 1] zero DestAddress or Protocol Id', 'warn', 'accept', 'accept'),
    ('FILTER_SPEC of 4 octets', rsvp(2, obj(10, 1, bytes((192, 0, 2, 1)))), '[Class-Num 10] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('IPv6 Flow-label SENDER_TEMPLATE of 8 octets', rsvp(1, obj(11, 3, bytes(8))),
     '[Class-Num 11] invalid length: 12', 'warn', 'accept', 'accept'),
    ('SENDER_TEMPLATE of SrcAddress 0', rsvp(1, obj(11, 1, bytes(6) + struct.pack('!H', 4000))),
     '[Class-Num 11] zero SrcAddress', 'warn', 'accept', 'accept'),
    ('IPv6 Flow-label FILTER_SPEC of SrcAddress 0', rsvp(2, obj(10, 3, bytes(16) + bytes((0, 0, 0, 1)))),
     '[Class-Num 10] zero SrcAddress', 'warn', 'accept', 'accept'),
)
#: A message 8 octets short of its RSVP Length, which a datagram holding it whole overruns.
OVERRUN = rsvp(1, SESSION, length=28)

#: Each object short of the fields its C-Type gives (RFC 2205 appendix A), an object holding
#: the octets those fields run into, and what its parse warns: a SESSION, an IPv6 SESSION, an
#: RSVP_HOP, an IPv6 RSVP_HOP, a TIME_VALUES, a FILTER_SPEC and an IPv6 SENDER_TEMPLATE.
SHORT = (
    (obj(1, 1, bytes((198, 51, 100, 1))), HOP, '[Class-Num 1] invalid length: 8'),
    (obj(1, 2, bytes(8)), HOP, '[Class-Num 1] invalid length: 12'),
    (obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES, '[Class-Num 3] invalid length: 8'),
    (obj(3, 2, bytes(8)), HOP, '[Class-Num 3] invalid length: 12'),
    (obj(5, 1), HOP, '[Class-Num 5] invalid length: 4'),
    (obj(10, 1, bytes((192, 0, 2, 1))), TIME_VALUES, '[Class-Num 10] invalid length: 8'),
    (obj(11, 2, bytes(8)), HOP, '[Class-Num 11] invalid length: 12'),
)
#: A message holding a short object, what its parse warns, and whether Wireshark 5.0.1 reads
#: the object's fields past the octets on the wire, which throws: each object last, then
#: followed by the object holding those octets, an IPv6 SESSION followed by one they run
#: past, and a SESSION last with the octets after the RSVP Length holding them, or not.
SHORTS = (
    *((rsvp(1, after, short), warning, True) for short, after, warning in SHORT),
    *((rsvp(1, short, after), warning, False) for short, after, warning in SHORT),
    (rsvp(1, SHORT[1][0], TIME_VALUES), SHORT[1][2], True),
    (rsvp(1, TIME_VALUES, SHORT[0][0], trailer=bytes((17, 0)) + struct.pack('!H', 5004)), SHORT[0][2], False),
    (rsvp(1, TIME_VALUES, SHORT[0][0], trailer=bytes((17, 0))), SHORT[0][2], True),
)

#: What each child runs, in a fresh interpreter, given this tree's root as its argument and the
#: cases as JSON on its standard input: a cold ``import pcapkit`` from this tree, then each
#: message on its own, rebuilt, constructed from its fields and behind IPv4, and each frame cut
#: as given, over IPv4 or the IP layer given, each RSVP layer read behind IPv4 or from a frame
#: then rebuilt.
CHILD = r'''
import io
import json
import logging
import struct
import sys
import warnings

import pcapkit

assert pcapkit.__file__.startswith(sys.argv[1]), pcapkit.__file__

from pcapkit.protocols.application.rsvp.protocol import RSVP
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import ProtocolWarning

cases = json.load(sys.stdin)
assert config.MIMIC == cases['mimic'], config.MIMIC

logged = []
handler = logging.Handler(logging.DEBUG)
handler.emit = lambda record: logged.append(record.getMessage())
logging.getLogger('pcapkit').addHandler(handler)
logging.getLogger('pcapkit').setLevel(logging.DEBUG)


def report(call):
    del logged[:]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            value, refused = call(), None
        except ProtocolError as error:
            value, refused = None, str(error)
    return value, {'refused': refused, 'warned': [str(item.message) for item in caught
                                                  if issubclass(item.category, ProtocolWarning)]}


def fields(data):
    end, offset, body = int.from_bytes(data[6:8], 'big'), 8, []
    while offset < end:
        length = int.from_bytes(data[offset:offset + 2], 'big')
        body.append({'class_num': data[offset + 2], 'c_type': data[offset + 3],
                     'contents': data[offset + 4:offset + length]})
        offset += length
    return {'type': data[1], 'checksum': data[2:4], 'body': body, 'payload': data[end:]}


def rebuild(layer, warned):
    if type(layer).__name__ == 'RSVP':
        out['rebuilds'].append([layer.data.hex(), warned, report(lambda: RSVP.from_data(layer.info).data.hex())])


def extract(frame, size, over):
    frame = bytes.fromhex(frame)
    capture = (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
               + struct.pack('<IIII', 1, 0, size, len(frame)) + frame[:size])
    payload, result = report(lambda: pcapkit.extract(fin=io.BytesIO(capture)).frame[0][over].payload)
    result.update(payload=type(payload).__name__)
    rebuild(payload, result['warned'])
    return payload, result


out = {'messages': {}, 'frames': [], 'inside': [], 'rebuilds': []}
for message, datagram in cases['messages']:
    data, datagram = bytes.fromhex(message), bytes.fromhex(datagram)
    layer, result = report(lambda: RSVP(data, len(data)))
    if layer is not None:
        result['rebuilt'] = report(lambda: RSVP.from_data(layer.info).data.hex())
    result['made'] = report(lambda: RSVP.from_fields(**fields(data)).data.hex())
    ipv4, result['ipv4'] = report(lambda: IPv4(datagram, len(datagram)).payload)
    result['ipv4'].update(payload=type(ipv4).__name__, error=ipv4.info.get('error'), logged=list(logged))
    rebuild(ipv4, result['ipv4']['warned'])
    out['messages'][message] = result
for frame, size in cases['frames']:
    out['frames'].append(extract(frame, size, 'IPv4')[1])
for frame, size, over in cases['inside']:
    payload, result = extract(frame, size, over)
    out['inside'].append(dict(result, error=None if payload is None else payload.info.get('error')))
print(json.dumps(out))
'''

#: An Ethernet frame over IPv4 holding a short object, the octets of it a capture holds, the
#: warning, and whether the first field Wireshark 5.0.1 reads past the capture runs past the
#: wire too, which it refuses: each object of :data:`SHORT` followed by the one holding the
#: octets its fields run into, cut two octets into it, as is an IPv6 SESSION followed by one
#: they run past; the SESSION last ahead of the octets on the wire that hold its fields, or
#: not, cut at the RSVP Length; and an RSVP_HOP of no contents last, cut there ahead of five.
CUTS = tuple((frame, len(frame) - uncaptured, warning, past) for frame, uncaptured, warning, past in (
    *((frames(rsvp(1, short, after))['IPv4'], len(after) - 2, warning, False) for short, after, warning in SHORT),
    (frames(SHORTS[2 * len(SHORT)][0])['IPv4'], len(TIME_VALUES) - 2, SHORT[1][2], False),
    (frames(SHORTS[2 * len(SHORT) + 1][0])['IPv4'], 4, SHORT[0][2], False),
    (frames(SHORTS[2 * len(SHORT) + 2][0])['IPv4'], 2, SHORT[0][2], True),
    (frames(rsvp(1, obj(3, 1), trailer=bytes(5)))['IPv4'], 5, '[Class-Num 3] invalid length: 4', False),
    # NOTE: summary_template reads an IPv4 SENDER_TEMPLATE's SrcPort first, which runs past the wire here.
    (frames(rsvp(1, obj(11, 1), trailer=bytes(5)))['IPv4'], 5, '[Class-Num 11] invalid length: 4', True),
))
#: An Ethernet frame over each IP layer whose Path message ends in a short object, the octets of
#: the frame a capture holds, to two into the object's contents, the IP layer, and the warning:
#: a SESSION, an IPv6 SESSION and an IPv6 RSVP_HOP, whose fields Wireshark 5.0.1 reads past the
#: wire, so it calls the frame Malformed, cut or whole.
INSIDE = tuple((frame, len(frame) - len(short) + 6, over, warning) for short, ahead, warning in (
    (obj(1, 1, bytes((198, 51, 100, 1))), (HOP, TIME_VALUES), '[Class-Num 1] invalid length: 8'),
    (obj(1, 2, ipaddress.ip_address('2001:db8::2').packed[:4]), (HOP, TIME_VALUES),
     '[Class-Num 1] invalid length: 8'),
    (obj(3, 2, ipaddress.ip_address('2001:db8::1').packed[:12]), (SESSION, TIME_VALUES),
     '[Class-Num 3] invalid length: 16'),
) for over, frame in frames(rsvp(1, *ahead, short)).items())


@functools.lru_cache(maxsize=None)
def outcome(value: 'Optional[str]') -> 'dict[str, Any]':
    """What :data:`CHILD` reports of :data:`SHORTS`, :data:`CUTS` and :data:`INSIDE` under ``PCAPKIT_MIMIC`` ``value``.

    Each frame of :data:`INSIDE` is read cut, then whole.

    """
    environ = {key: item for key, item in os.environ.items() if not key.startswith('PCAPKIT_')}
    environ.pop('PYTHONSAFEPATH', None)
    if value is not None:
        environ['PCAPKIT_MIMIC'] = value
    environ['PYTHONPATH'] = os.pathsep.join(filter(None, [str(ROOT), environ.get('PYTHONPATH')]))
    cases = {'mimic': value, 'messages': [[message.hex(), ipv4(message).hex()] for message, *_ in SHORTS],
             'frames': [[frame.hex(), size] for frame, size, *_ in CUTS],
             'inside': [[frame.hex(), size, over] for frame, cut, over, _ in INSIDE for size in (cut, len(frame))]}
    result = subprocess.run([sys.executable, '-c', CHILD, str(ROOT)], cwd=str(ROOT), env=environ,  # nosec: B603
                            input=json.dumps(cases), capture_output=True, text=True,
                            timeout=scale_timeout(120), check=False)
    if result.returncode != 0:
        raise AssertionError(f'child under PCAPKIT_MIMIC={value!r} exited {result.returncode}:\n{result.stderr}')
    return json.loads(result.stdout.splitlines()[-1])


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
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.intserv_parameter import IntServParameter
        from pcapkit.const.rsvp.intserv_service import IntServService
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.const.rsvp.sender_template_c_type import SenderTemplateCType
        from pcapkit.const.rsvp.sender_tspec_c_type import SenderTspecCType
        from pcapkit.const.rsvp.session_c_type import SessionCType
        from pcapkit.const.rsvp.time_values_c_type import TimeValuesCType
        from pcapkit.protocols.application.rsvp.data import (FilterSpec, Hop, IntServ,
                                                             IntServFragment, Session, TimeValues,
                                                             TokenBucketTSpec)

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
            (36, ClassNum.SENDER_TSPEC, SenderTspecCType.Int_serv),
        ])
        tspec = TokenBucketTSpec(number=IntServParameter.TOKEN_BUCKET_TSPEC, invalid=False, flags=0, length=5,
                                 rate=1000.0, bucket_size=2000.0, peak_rate=float('inf'), min_policed_unit=64,
                                 max_packet_size=1500)
        self.assertEqual([item.contents for item in info.body], [
            Session(address=ipaddress.ip_address('198.51.100.1'), protocol=TransType.UDP, police=True, reserved=0,
                    port=5004),
            Hop(address=ipaddress.ip_address('192.0.2.1'), lih=7), TimeValues(refresh_period=30000),
            FilterSpec(address=ipaddress.ip_address('192.0.2.1'), reserved=0, port=4000),
            IntServ(version=0, reserved=0, length=7, fragments=(IntServFragment(
                service=IntServService.Generic, break_bit=False, reserved=0, length=6, parameters=(tspec,)),)),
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

    def test_a_filter_spec_or_sender_template_reads_the_layout_of_its_c_type(self) -> None:
        """RFC 2205 appendix A.9 and A.10: C-Type 1 of IPv4, 2 of IPv6, and 3 of IPv6 with a Flow Label."""
        from pcapkit.protocols.application.rsvp.data import FilterSpec, FlowLabelFilterSpec

        address = ipaddress.ip_address('2001:db8::1')
        for class_num in (10, 11):
            with self.subTest(class_num=class_num), collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(2, obj(class_num, 1, bytes((192, 0, 2, 1, 0, 1)) + struct.pack('!H', 0)),
                                          obj(class_num, 2, address.packed + bytes((2, 0))
                                              + struct.pack('!H', 4000)),
                                          obj(class_num, 3, address.packed + bytes((0xFF, 0x12, 0x34, 0x56)))))
                self.assertEqual([item.contents for item in packet.info.body], [
                    FilterSpec(address=ipaddress.ip_address('192.0.2.1'), reserved=1, port=0),
                    FilterSpec(address=address, reserved=0x200, port=4000),
                    FlowLabelFilterSpec(address=address, reserved=0xFF, flow_label=0x123456),
                ])
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_each_message_type_of_rfc_2205_reads_its_objects(self) -> None:
        """Types 1 to 7, 20, 25 and 26 are of objects; any other is kept.

        RFC 2205 section 3.1, RFC 3209 section 5.1, and RFC 2747 section 4.3 under RFC 3097's types.
        """
        from pcapkit.const.rsvp.class_num import ClassNum

        for type_ in range(256):
            with self.subTest(type=type_), collect_protocol_warnings() as messages:
                body = self._parse(rsvp(type_, TIME_VALUES)).info.body
                if 1 <= type_ <= 7 or type_ in (20, 25, 26):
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
            (obj(11, 7, bytes(12)), ClassNum.SENDER_TEMPLATE, 7),  # RFC 3209 section 4.6.2.1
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

    def test_each_object_is_read_by_its_c_type_under_each_mimic(self) -> None:
        """Not by its Class-Num alone, as Scapy 2.8.0 reads an RSVP_HOP or a TIME_VALUES.

        Nor is a short object of no format refused under ``wireshark``, though Wireshark reads a
        SESSION of C-Type 7 and an RSVP_HOP of C-Type 3 or 4 by the layouts RFC 3209 and RFC 3473
        give them, calling the frame "Malformed Packet" where the fields it reads run past the
        octets on the wire, as where such an object ends the message.

        """
        lih = struct.pack('!I', 7)
        cases = (
            (rsvp(1, obj(3, 2, bytes(range(0x20, 0x30)) + lih), TIME_VALUES), ('Hop', 'TimeValues')),
            # NOTE: An IPv4 IF_ID RSVP_HOP of one TLV, and an IPv6 one (RFC 3473 section 8.1.1).
            (rsvp(1, obj(3, 3, bytes((192, 0, 2, 1)) + lih + struct.pack('!HH', 1, 8) + bytes((192, 0, 2, 2))),
                  TIME_VALUES), ('bytes', 'TimeValues')),
            (rsvp(1, obj(3, 4, ipaddress.ip_address('2001:db8::1').packed + lih), TIME_VALUES),
             ('bytes', 'TimeValues')),
            *((rsvp(1, obj(5, 2, contents), HOP), ('bytes', 'Hop')) for contents in (b'', bytes(4), bytes(8))),
            (rsvp(1, HOP, TIME_VALUES, obj(1, 7, bytes((198, 51, 100, 1)))), ('Hop', 'TimeValues', 'bytes')),
            (rsvp(1, SESSION, obj(3, 3)), ('Session', 'bytes')),
            (rsvp(1, HOP, TIME_VALUES, obj(11, 7, bytes(4))), ('Hop', 'TimeValues', 'bytes')),
        )
        for (message, kinds), value in itertools.product(cases, VALUES):
            with self.subTest(message=message.hex(), mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    packet = self._parse(message)
                    self.assertEqual(tuple(type(item.contents).__name__ for item in packet.info.body), kinds)
                    self._assert_rebuilds(packet)
                self.assertEqual(messages, [])
        self.assertEqual(self._parse(cases[0][0]).info.body[0].contents.address,
                         ipaddress.ip_address(bytes(range(0x20, 0x30))))

    def test_octets_past_the_rsvp_length_are_the_next_layer(self) -> None:
        packet = self._parse(PATH + b'\xde\xad')
        self.assertEqual((packet.length, packet.info.length), (len(PATH), len(PATH)))
        self.assertEqual((type(packet.payload).__name__, packet.payload.data), ('Raw', b'\xde\xad'))
        self._assert_rebuilds(packet)

    def test_octets_past_the_length_given_are_not_on_the_wire(self) -> None:
        """So ``wireshark`` refuses a short SESSION whose Port only data past that length holds."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        short, _, warning = SHORT[0]
        message = rsvp(1, TIME_VALUES, short)
        data = message + bytes((17, 0)) + struct.pack('!H', 5004)
        with mimic('wireshark'):
            with self.assertRaises(ProtocolError) as context:
                RSVP(data, len(message))
            self.assertEqual(str(context.exception), f'RSVP: {warning}')
            with collect_protocol_warnings() as messages:
                packet = RSVP(data, len(data))
            self.assertEqual((packet.info.body[-1].contents, packet.payload.data), (short[4:], data[len(message):]))
        self.assertEqual(messages, [])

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

    def test_a_frame_no_layer_bounds_rebuilds_whole_as_its_parse(self) -> None:
        """Rebuilt whole, a frame cut behind an IPv4 Total Length of 0 reads as its parse did (#4101).

        The rebuild has no frame's lengths, so the cut its parse read in the body tells
        the RSVP Length past the octets captured from an overrun. At every cut, with and
        without octets past the message on the wire, under the default and ``wireshark``
        mimics, the rebuild from the data model and its dict gives the parse's octets,
        data model and dict, and warns of nothing the parse did not.
        """
        def frame(message: bytes) -> bytes:
            datagram = ipv4(message)
            return wire.ethernet(datagram[:2] + bytes(2) + datagram[4:], 0x0800)

        for value, tail in itertools.product((None, 'wireshark'), (b'', b'tail!!')):
            whole = frame(PATH + tail)
            for cut in range(1, len(PATH) + len(tail) + 1):
                with self.subTest(mimic=value, tail=len(tail), cut=cut), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        link = extract(whole, len(whole) - cut).payload
                    for data in (link.info, link.info.to_dict()):
                        with collect_protocol_warnings() as messages:
                            rebuilt = type(link).from_data(data)
                        self.assertEqual((rebuilt.data, rebuilt.info.to_dict(), [m for m in messages if m not in parsed]),
                                         (link.data, link.info.to_dict(), []))
                        self.assertEqual(rebuilt.info, link.info)

    def test_a_frame_no_layer_bounds_rebuilds_its_wire_count_as_its_parse(self) -> None:
        """Rebuilt whole, a cut frame counts the octets the capture missed on the wire (#4101).

        Behind an IPv4 Total Length of 0 the parse counts them from the frame's
        lengths, which the info records for the rebuild. A Length past the wire, a
        short last object and a RECORD_ROUTE subobject past the object are read at
        every cut, with and without octets past the message, under every mimic,
        and behind a declared Total Length, whose parse counts none, as the
        control. The rebuild from the data model and its dict gives the parse's
        octets, data model, dict, ``repr`` and ``str``.
        """
        def tso(message: bytes) -> bytes:
            datagram = ipv4(message)
            return wire.ethernet(datagram[:2] + bytes(2) + datagram[4:], 0x0800)

        record = obj(21, 1, bytes((0x01, 8, 192, 0, 2, 1, 32, 0)) + bytes((0x01, 200, 1, 2)))
        messages = {
            'a Length past the wire': rsvp(1, SESSION, HOP, length=60),
            'a short last SESSION': rsvp(1, HOP, obj(1, 1, bytes((198, 51, 100, 1)), length=8)),
            'a short last HOP': rsvp(1, SESSION, obj(3, 1, bytes((192, 0, 2, 1)), length=8)),
            'a RECORD_ROUTE subobject past the object': rsvp(1, SESSION, record),
        }
        for (label, message), tail, value, framing in itertools.product(
                messages.items(), (b'', b'tail!!', bytes(40)), VALUES, ('tso', 'declared')):
            whole = tso(message + tail) if framing == 'tso' else wire.ethernet(ipv4(message + tail), 0x0800)
            for cut in range(1, len(message) + len(tail) + 1):
                with mimic(value):
                    link = extract(whole, len(whole) - cut).payload
                    for data in (link.info, link.info.to_dict()):
                        with self.subTest(message=label, tail=len(tail), mimic=value, framing=framing, cut=cut):
                            rebuilt = type(link).from_data(data)
                            self.assertEqual((rebuilt.data, rebuilt.info.to_dict(), repr(rebuilt.info),
                                              str(rebuilt.info)),
                                             (link.data, link.info.to_dict(), repr(link.info), str(link.info)))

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

        # A DREQ (RFC 2745) read as 32-bit words by a pair of callables, once registered.
        dreq = MessageType.DREQ
        self.assertNotIn(dreq, RSVP.__message__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_rsvp_message(dreq, (parser, constructor))
                RSVP.register_message(dreq, (parser, constructor))
            packet = self._parse(rsvp(8, TIME_VALUES))
            self.assertEqual(packet.info.body, (0x00080501, 30000))
            self.assertEqual(RSVP.from_fields(type=dreq, checksum=bytes(2), body=(0x00080501, 30000)).data,
                             rsvp(8, TIME_VALUES))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP message .+ already registered, overwriting$'):
                RSVP.register_message(dreq, 'unknown')
        finally:
            RSVP.__message__.pop(dreq, None)
        self.assertEqual(self._parse(rsvp(8, TIME_VALUES)).info.body, TIME_VALUES)

        with self.assertRaises(RegistryError):
            register_rsvp_message(ClassNum.SESSION, 'unknown')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'^method must be a valid RSVP message parser function$'):
            register_rsvp_message(dreq, 'bogus')
        try:
            RSVP.__message__[dreq] = 'bogus'
            with self.assertRaisesRegex(ProtocolError, r"^RSVP: no message methods named 'bogus'$"):
                RSVP.from_fields(type=dreq)
        finally:
            RSVP.__message__.pop(dreq, None)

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

        # A DREQ (RFC 2745) read as objects, once registered.
        dreq = MessageType.DREQ
        try:
            RSVP.register_message(dreq, 'objects')
            packet = self._parse(rsvp(8, NULL))
            self.assertEqual([(item.class_num, item.contents) for item in packet.info.body],
                             [(ClassNum.NULL, NULL[4:])])
            self._assert_rebuilds(packet)
        finally:
            RSVP.__message__.pop(dreq, None)

        # A NULL object read by a pair of callables, once registered.
        style, parser, constructor = self._style_format()
        code = ClassNum.NULL
        self.assertNotIn(code, RSVP.__object__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_rsvp_object(code, (parser, constructor))
                RSVP.register_object(code, (parser, constructor))
            packet = self._parse(rsvp(1, NULL))
            self.assertEqual(packet.info.body[0].contents, style(flags=0, option_vector=0b01010))
            self.assertEqual(RSVP.from_fields(checksum=bytes(2), body=[
                {'class_num': 0, 'contents': {'flags': 0, 'option_vector': 0b01010}}]).data, rsvp(1, NULL))
            self._assert_rebuilds(packet)
            # NOTE: Contents a cut ends inside are short of the format, which reads none of them.
            with collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(1, NULL)[:14])
            self.assertEqual((packet.info.body[0].contents, messages), (NULL[4:6], []))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP object .+ already registered, overwriting$'):
                RSVP.register_object(code, 'unknown')
        finally:
            RSVP.__object__.pop(code, None)
        self.assertEqual(self._parse(rsvp(1, NULL)).info.body[0].contents, NULL[4:])

        with self.assertRaises(RegistryError):
            register_rsvp_object(8, 'unknown')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'^method must be a valid RSVP object parser function$'):
            register_rsvp_object(code, 'bogus')

    def test_an_object_override_restores_the_shipped_entry(self) -> None:
        """A SESSION read by a pair of callables is decoded again once the shipped entry is handed back."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.corekit.infoclass import info_final
        from pcapkit.foundation.registry.protocols.application import register_rsvp_object
        from pcapkit.protocols.application.rsvp.data import ObjectContents
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.warnings import RegistryWarning

        @info_final
        class Words(ObjectContents):
            """The contents as 32-bit words."""

            words: 'tuple[int, ...]'

        def parser(class_num, c_type, data):  # type: ignore[no-untyped-def]  # pylint: disable=unused-argument
            return Words(words=struct.unpack(f'!{len(data) // 4}I', data))

        def constructor(class_num, c_type, data):  # type: ignore[no-untyped-def]  # pylint: disable=unused-argument
            return struct.pack(f'!{len(data["words"])}I', *data['words'])

        code, shipped, session = ClassNum.SESSION, dict(RSVP.__object__), self._parse(PATH).info.body[0]
        try:
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP object .+ already registered, overwriting$'):
                register_rsvp_object(code, (parser, constructor))
            packet = self._parse(PATH)
            self.assertEqual(packet.info.body[0].contents, Words(words=struct.unpack('!2I', SESSION[4:])))
            self._assert_rebuilds(packet)
            with self.assertWarnsRegex(RegistryWarning, r'^RSVP object .+ already registered, overwriting$'):
                register_rsvp_object(code, shipped[code])
            self.assertIs(RSVP.__object__[code], shipped[code])
            self.assertEqual(dict(RSVP.__object__), shipped)
            self.assertEqual(self._parse(PATH).info.body[0], session)
        finally:
            RSVP.__object__.clear()
            RSVP.__object__.update(shipped)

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

    def test_contents_breaking_their_format_are_kept_as_octets(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.data import TimeValues

        with collect_protocol_warnings():
            packet = self._parse(rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES))
        self.assertEqual([item.class_num for item in packet.info.body], [ClassNum.RSVP_HOP, ClassNum.TIME_VALUES])
        # NOTE: The objects after it are read on, and decoded.
        self.assertEqual([item.contents for item in packet.info.body],
                         [bytes((192, 0, 2, 1)), TimeValues(refresh_period=30000)])

    def test_contents_a_registered_format_refuses_are_kept_as_octets(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        style, parser, constructor = self._style_format()
        RSVP.register_object(ClassNum.NULL, (parser, constructor))
        try:
            self._assert_rule('NULL of 8 octets', rsvp(1, obj(0, 1, bytes(8))), '[Class-Num 0] invalid length: 12',
                              'warn', 'accept', 'accept')
            # NOTE: The objects after it are read on.
            with collect_protocol_warnings():
                packet = self._parse(rsvp(1, obj(0, 1, bytes(8)), NULL))
            self.assertEqual([item.contents for item in packet.info.body],
                             [bytes(8), style(flags=0, option_vector=0b01010)])
        finally:
            RSVP.__object__.pop(ClassNum.NULL, None)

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
        warning = 'RSVP: [Class-Num 17] invalid length: 10, not a multiple of 4'
        with collect_protocol_warnings() as parsed:
            packet = self._parse(rsvp(1, obj(17, 1, bytes(6)))[:14])
        with collect_protocol_warnings() as rebuilt:
            self._assert_rebuilds(packet)
        self.assertEqual((parsed, rebuilt), ([warning], [warning, warning]))

    def test_a_cut_keeps_the_size_rule(self) -> None:
        """Contents a cut ends inside are checked by the Length and C-Type it leaves, as a whole object's are.

        Each object is last, so the fields Wireshark reads of a short one run past the wire, but
        for the first it reads of an IPv6 SENDER_TEMPLATE, its SrcAddress, and a Flow-label one's
        data, which end on it; those of a long TIME_VALUES end on it, or inside the octets captured.

        """
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        # NOTE: The object, the octets of its contents captured, the warning, and what Wireshark does.
        cases = (
            (obj(1, 1, bytes((198, 51, 100, 1))), 2, '[Class-Num 1] invalid length: 8', 'refuse'),
            (obj(1, 2, bytes(4)), 2, '[Class-Num 1] invalid length: 8', 'refuse'),
            (obj(3, 2, bytes(12)), 2, '[Class-Num 3] invalid length: 16', 'refuse'),
            (obj(5, 1, bytes(8)), 2, '[Class-Num 5] invalid length: 12', 'warn'),
            (obj(5, 1, bytes(8)), 6, '[Class-Num 5] invalid length: 12', 'accept'),
            (obj(10, 1, bytes((192, 0, 2, 1))), 2, '[Class-Num 10] invalid length: 8', 'refuse'),
            # NOTE: Wireshark reads an IPv6 one's SrcAddress, which ends on the wire, ahead of its SrcPort.
            (obj(11, 2, bytes(16)), 2, '[Class-Num 11] invalid length: 20', 'warn'),
            # NOTE: And a Flow-label one's contents as data, to the Length.
            (obj(11, 3, bytes(8)), 2, '[Class-Num 11] invalid length: 12', 'warn'),
        )
        for (item, held, warning, wireshark), value in itertools.product(cases, VALUES):
            message = rsvp(1, HOP, item)
            data = message[:len(message) - len(item) + 4 + held]
            verdict = {'wireshark': wireshark, 'scapy': 'accept'}.get(value, 'warn')  # type: ignore[arg-type]
            with self.subTest(object=item.hex(), held=held, mimic=value), mimic(value):
                if verdict == 'refuse':
                    with self.assertRaises(ProtocolError) as context:
                        self._parse(data)
                    self.assertEqual(str(context.exception), f'RSVP: {warning}')
                    continue
                expected = [] if verdict == 'accept' else [f'RSVP: {warning}']
                with collect_protocol_warnings() as parsed:
                    packet = self._parse(data)
                with collect_protocol_warnings() as rebuilt:
                    again = RSVP.from_data(packet.info)
                self.assertEqual((packet.info.body[-1].contents, parsed, again.data, rebuilt),
                                 (item[4:4 + held], expected, data, expected))
        # NOTE: A C-Type of no format, and a format registered as callables, give no size by the header.
        _, parser, constructor = self._style_format()
        for message, registered in ((rsvp(1, HOP, obj(1, 3, bytes(4))), False),
                                    (rsvp(1, HOP, obj(1, 1, bytes(4))), True)):
            entries = {ClassNum.SESSION: (parser, constructor)} if registered else {}
            with self.subTest(message=message.hex()), mock.patch.dict(RSVP.__object__, entries), \
                    collect_protocol_warnings() as messages:
                packet = self._parse(message[:-2])
                self.assertEqual(packet.info.body[-1].contents, bytes(2))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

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
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType
        from pcapkit.protocols.application.rsvp.data import FilterSpec, Hop, TimeValues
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
                {'class_num': 12, 'c_type': 2, 'contents': SENDER_TSPEC[4:], 'length': len(SENDER_TSPEC)},
            ]}, PATH),
            ({'type': 2, 'body': [
                {'class_num': 1, 'c_type': 2, 'contents': {'address': address, 'protocol': 6, 'reserved': 1,
                                                           'port': 80}},
                {'class_num': 3, 'c_type': 2, 'contents': Hop(address=address, lih=0)},
            ]}, rsvp(2, obj(1, 2, address.packed + bytes((6, 2)) + struct.pack('!H', 80)), obj(3, 2, address.packed
                                                                                               + bytes(4)))),
            ({'type': MessageType.Path, 'ttl': 63, 'body': [
                {'class_num': ClassNum.SESSION, 'contents': SESSION[4:]},
                {'class_num': 3, 'c_type': RSVPHopCType.IPv4, 'contents': HOP[4:]},
                {'class_num': 5, 'contents': TIME_VALUES[4:]},
                {'class_num': 11, 'contents': SENDER_TEMPLATE[4:]},
                {'class_num': 12, 'c_type': 2, 'contents': SENDER_TSPEC[4:], 'length': len(SENDER_TSPEC)},
            ]}, PATH),
            ({'type': 2, 'body': [
                {'class_num': 10, 'c_type': 3, 'contents': {'address': address, 'flow_label': 0x123456}},
                {'class_num': 11, 'c_type': 2, 'contents': FilterSpec(address=address, reserved=1, port=80)},
            ]}, rsvp(2, obj(10, 3, address.packed + bytes((0, 0x12, 0x34, 0x56))),
                     obj(11, 2, address.packed + bytes((0, 1)) + struct.pack('!H', 80)))),
            ({'type': 8, 'flags': 1, 'reserved': 255, 'body': TIME_VALUES}, rsvp(8, TIME_VALUES, flags=1,
                                                                                 reserved=255)),
            ({'type': 5}, rsvp(5)),
            ({'type': 8}, rsvp(8)),
        )
        for kwargs, octets in cases:
            with self.subTest(octets=octets.hex()), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(checksum=bytes(2), **kwargs)
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(RSVP.from_data(self._parse(made.data).info)), octets)
            self.assertEqual(messages, [])

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.rsvp.data import FilterSpec, FlowLabelFilterSpec
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, UnexpectedKeyword

        session = {'address': '198.51.100.1', 'protocol': 17}
        address = ipaddress.ip_address('2001:db8::1')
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
            ({'type': 8, 'body': [{'class_num': 1}]}, r"^RSVP: \[Type 8\] invalid body: \[\{'class_num': 1\}\]$"),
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
            ({'body': [{'class_num': 17, 'contents': {'x': 1}}]},
             r"^RSVP: \[Class-Num 17\] has no format for contents \{'x': 1\}$"),
            ({'body': [{'class_num': 1, 'c_type': 3, 'contents': session}]},
             r'^RSVP: \[Class-Num 1\] no format for C-Type 3$'),
            ({'body': [{'class_num': 3, 'c_type': 5, 'contents': {}}]},
             r'^RSVP: \[Class-Num 3\] no format for C-Type 5$'),
            ({'body': [{'class_num': 5, 'c_type': 2, 'contents': {}}]},
             r'^RSVP: \[Class-Num 5\] no format for C-Type 2$'),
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
            ({'body': [{'class_num': 10, 'c_type': 4, 'contents': {}}]},
             r'^RSVP: \[Class-Num 10\] no format for C-Type 4$'),
            ({'body': [{'class_num': 11, 'contents': {'address': '192.0.2.1', 'reserved': 1 << 16}}]},
             r'^RSVP: invalid \[Class-Num 11\] reserved: 65536$'),
            ({'body': [{'class_num': 10, 'c_type': 3, 'contents': {'address': '2001:db8::1', 'reserved': 256}}]},
             r'^RSVP: invalid \[Class-Num 10\] reserved: 256$'),
            ({'body': [{'class_num': 10, 'c_type': 3, 'contents': {'address': '2001:db8::1', 'flow_label': 1 << 24}}]},
             r'^RSVP: invalid \[Class-Num 10\] flow_label: 16777216$'),
            ({'body': [{'class_num': 11, 'contents': {'port': 4000}}]}, r'^RSVP: \[Class-Num 11\] zero SrcAddress$'),
            # NOTE: A model of the other C-Type's layout, whose fields the octets would drop (#3572).
            ({'body': [{'class_num': 10, 'c_type': 3, 'contents': FilterSpec(address=address, reserved=0, port=1)}]},
             r'^RSVP: \[Class-Num 10\] invalid contents for C-Type 3: FilterSpec$'),
            ({'body': [{'class_num': 11, 'c_type': 2,
                        'contents': FlowLabelFilterSpec(address=address, reserved=0, flow_label=1)}]},
             r'^RSVP: \[Class-Num 11\] invalid contents for C-Type 2: FlowLabelFilterSpec$'),
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ProtocolError, message):
                RSVP.from_fields(**kwargs)
        with self.assertRaisesRegex(FieldValueError, r"^RSVP: \[Class-Num 1\] address: Expected 4 octets in "):
            RSVP.from_fields(body=[{'class_num': 1, 'contents': {'address': '2001:db8::1', 'protocol': 17}}])
        with self.assertRaisesRegex(FieldValueError, r'^RSVP: \[Class-Num 3\] address: must not be a bool'):
            RSVP.from_fields(body=[{'class_num': 3, 'contents': {'address': True}}])
        with self.assertRaisesRegex(FieldValueError, r'^RSVP: \[Class-Num 10\] address: IP version mismatch: 4 != 6$'):
            RSVP.from_fields(body=[{'class_num': 10, 'c_type': 3,
                                    'contents': {'address': ipaddress.ip_address('192.0.2.1')}}])
        for item in ({'class_num': 1, 'contents': {**session, 'x': 1}}, {'class_num': 1, 'contents': b'', 'x': 1}):
            with self.subTest(item=item), self.assertRaisesRegex(UnexpectedKeyword, r"^RSVP: \[Class-Num 1\] "
                                                                                    r"unexpected keyword\(s\): 'x'$"):
                RSVP.from_fields(body=[item])
        # NOTE: A field of the other C-Type's layout, which the octets would drop (#3572).
        for item, key in (({'class_num': 10, 'c_type': 3, 'contents': {'address': address, 'port': 1}}, 'port'),
                          ({'class_num': 11, 'contents': {'address': '192.0.2.1', 'flow_label': 1}}, 'flow_label')):
            message = rf"^RSVP: \[Class-Num {item['class_num']}\] unexpected keyword\(s\): '{key}'$"
            with self.subTest(item=item), self.assertRaisesRegex(UnexpectedKeyword, message):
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
                self.assertEqual(bytes(layer.payload), PATH)
                self.assertEqual(layer.payload.info.body[2].contents.refresh_period, 30000)

    def test_the_package_exports_its_schema_and_data(self) -> None:
        from pcapkit.protocols.application import rsvp as package
        from pcapkit.protocols.application.rsvp import data, schema

        self.assertEqual(package.__all__, ['RSVP'])
        self.assertIs(package.Schema_RSVP, schema.RSVP)
        for name in data.__all__:
            with self.subTest(name=name):
                self.assertIs(getattr(package, f'Data_{name}'), getattr(data, name))


class TestShortObjectsUnderEachMimic(unittest.TestCase):
    """Each of :data:`SHORTS`, :data:`CUTS` and :data:`INSIDE`, in a fresh interpreter per ``PCAPKIT_MIMIC`` value.

    ``PCAPKIT_MIMIC`` is read at import, so each value is set before the child starts.

    """

    def test_wireshark_refuses_where_it_reads_past_the_octets_on_the_wire(self) -> None:
        """There alone, and quietly behind IPv4 (#3296, #2588); every other value is as its row has it."""
        for value in VALUES:
            report = outcome(value)['messages']
            for message, warning, past in SHORTS:
                error = f'RSVP: {warning}'
                refused = value == 'wireshark' and past
                warned = [] if refused or value in ('wireshark', 'scapy') else [error]
                built = value in ('wireshark', 'scapy') and not refused
                parsed = {'refused': error if refused else None, 'warned': warned}
                if not refused:
                    parsed['rebuilt'] = [message.hex(), {'refused': None, 'warned': warned}]
                parsed['made'] = [message.hex() if built else None,
                                  {'refused': None if built else error, 'warned': []}]
                # NOTE: Behind IPv4 a refusal keeps the message as Raw and logs nothing (#2588), and a
                # warning logs its message.
                parsed['ipv4'] = {'refused': None, 'warned': warned, 'payload': 'Raw' if refused else 'RSVP',
                                  'error': error if refused else None, 'logged': warned}
                with self.subTest(mimic=value, message=message.hex()):
                    self.assertEqual(report[message.hex()], parsed)

    def test_wireshark_reads_one_a_capture_cuts_inside_the_wire_as_unset(self) -> None:
        """As a cut stays a short read (#2880), and refuses one whose fields run past the wire too, quietly."""
        for value in VALUES:
            for index, ((_, _, warning, past), result) in enumerate(zip(CUTS, outcome(value)['frames'])):
                refused = value == 'wireshark' and past
                warned = [] if refused or value == 'scapy' else [f'RSVP: {warning}']
                payload = 'Raw' if refused else 'RSVP'
                with self.subTest(mimic=value, frame=index):
                    self.assertEqual(result, {'refused': None, 'warned': warned, 'payload': payload})

    def test_a_cut_inside_a_short_object_reports_what_the_whole_one_does(self) -> None:
        """Its Length and C-Type are captured, so only the contents octets it lacks are the short read's (#2880)."""
        for value in VALUES:
            report = outcome(value)['inside']
            for index, (_, _, over, warning) in enumerate(INSIDE):
                refused = value == 'wireshark'
                warned = [] if value in ('wireshark', 'scapy') else [f'RSVP: {warning}']
                expected = {'refused': None, 'warned': warned, 'payload': 'Raw' if refused else 'RSVP',
                            'error': f'RSVP: {warning}' if refused else None}
                with self.subTest(mimic=value, frame=index, over=over):
                    self.assertEqual(report[2 * index:2 * index + 2], [expected, expected])

    def test_a_rebuild_reports_what_its_parse_reported(self) -> None:
        """Each RSVP layer behind IPv4 and in a frame rebuilds byte-exactly, warning as its parse did (#3234)."""
        for value in VALUES:
            report = outcome(value)
            layers = [item['ipv4'] for item in report['messages'].values()] + report['frames'] + report['inside']
            self.assertEqual(len(report['rebuilds']), [item['payload'] for item in layers].count('RSVP'))
            for data, warned, rebuilt in report['rebuilds']:
                with self.subTest(mimic=value, data=data):
                    self.assertEqual(rebuilt, [data, {'refused': None, 'warned': warned}])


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

    def test_scapy_reads_each_short_object(self) -> None:
        """Whether or not Wireshark reads its fields past the octets on the wire."""
        for message, *_ in SHORTS:
            with self.subTest(message=message.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(message)[0], 'RSVP')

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

    def test_scapy_keeps_a_session_of_c_type_1_or_2_as_raw(self) -> None:
        for raw in (SESSION, obj(1, 2, bytes(20))):
            with self.subTest(c_type=raw[3]):
                self.assertEqual(self.layers(rsvp(1, raw, TIME_VALUES)), ['RSVP', 'RSVP_Object', 'Raw'])

    def test_scapy_reads_a_hop_whatever_its_length(self) -> None:
        """Its LIH comes out of the header of the object after it."""
        from scapy.layers.inet import IP

        hop = IP(ipv4(rsvp(1, obj(3, 1, bytes((192, 0, 2, 1))), TIME_VALUES)))['RSVP_HOP']
        self.assertEqual((hop.neighbor, hop.inface), ('192.0.2.1', int.from_bytes(TIME_VALUES[:4], 'big')))

    def test_scapy_reads_an_rsvp_hop_or_a_time_values_whatever_its_c_type(self) -> None:
        """``RSVP_HOP`` reads 8 octets and ``RSVP_Time`` 4 of any C-Type, the octets after them as the next object."""
        from scapy.layers.inet import IP

        lih = struct.pack('!I', 7)
        # NOTE: An IPv6 and an IPv4 IF_ID RSVP_HOP (RFC 2205 appendix A.2, RFC 3473 section 8.1.1), what Scapy
        # reads their first 8 octets as, and the Length it reads of the object after them.
        for raw, fields in ((obj(3, 2, bytes(range(0x20, 0x30)) + lih), ('32.33.34.35', 0x24252627, 0x2829)),
                            (obj(3, 3, bytes((192, 0, 2, 1)) + lih + struct.pack('!HH', 1, 8) + bytes((192, 0, 2, 2))),
                             ('192.0.2.1', 7, 1))):
            message = rsvp(1, raw, TIME_VALUES)
            with self.subTest(c_type=raw[3]), assert_no_logs(self, 'scapy', logging.WARNING):
                hop = IP(ipv4(message))['RSVP_HOP']
                self.assertEqual((hop.neighbor, hop.inface, hop.payload.Length), fields)
                self.assertNotIn('RSVP_Time', self.layers(message))
        hop = obj(3, 4, ipaddress.ip_address('2001:db8::1').packed + lih)
        self.assertEqual(self.layers(rsvp(1, hop))[:3], ['RSVP', 'RSVP_Object', 'RSVP_HOP'])
        message = rsvp(1, obj(5, 2, struct.pack('!I', 30000)), HOP)
        self.assertEqual(self.layers(message), ['RSVP', 'RSVP_Object', 'RSVP_Time', 'RSVP_Object', 'RSVP_HOP'])
        self.assertEqual(IP(ipv4(message))['RSVP_Time'].refresh, 30000)

    def test_scapy_keeps_a_filter_spec_or_sender_template_as_data(self) -> None:
        """``RSVP_Data`` reads its octets by the Length, whatever the C-Type or the size of the contents."""
        from scapy.layers.inet import IP

        for raw in (obj(10, 1, bytes((192, 0, 2, 1))), obj(11, 1, bytes(6) + struct.pack('!H', 4000)),
                    obj(11, 2, bytes(8)), obj(10, 3, bytes(20))):
            message = rsvp(1, HOP, raw, TIME_VALUES)
            with self.subTest(object=raw.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(message), ['RSVP', 'RSVP_Object', 'RSVP_HOP', 'RSVP_Object', 'RSVP_Data',
                                                        'RSVP_Object', 'RSVP_Time'])
                self.assertEqual(IP(ipv4(message))['RSVP_Data'].Data, raw[4:])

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
