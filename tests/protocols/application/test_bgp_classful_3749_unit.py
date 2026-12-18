# -*- coding: utf-8 -*-
"""BGP-2 and BGP-3 over TCP port 179 (#3749).

A ``BGPv2`` layer reads as one message, its header and an OPEN and a NOTIFICATION by
their fields, the octets past the header of another Type kept raw, each further
message in its TCP segment as a further layer, and rebuilds byte for byte, from its
data model and from the fields it is made of. A ``BGPv3`` layer reads alike, but for
its OPEN, which adds a BGP Identifier (RFC 1267, Appendix 2), so the cases but an
OPEN's run on both. Under ``PCAPKIT_MIMIC`` their header follows the engines, which
read it as BGP-4's. Their base gives an OPEN the member of its Version, and another
message the member a ``BGPContext`` names; through TCP, port 179 is bound to a member
here where a message is cut before an OPEN's Version. Every octet string is built
here.

"""
from __future__ import annotations

import contextlib
import os
import re
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, collect_protocol_warnings, mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional, Union

    Outcome = Union[tuple[str, ...], 'Refused']

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

MARKER = b'\xff' * 16
ZEROS = bytes(16)


def msg(type_: int, body: bytes = b'', *, marker: bytes = MARKER, length: 'Optional[int]' = None) -> bytes:
    """A message of ``type_`` carrying ``body`` (RFC 1163 section 4.1)."""
    return marker + struct.pack('!HB', 19 + len(body) if length is None else length, type_) + body


def open2(*, version: int = 2, code: int = 0, auth: bytes = b'', marker: bytes = MARKER) -> bytes:
    """A BGP-2 OPEN from AS 65001 of a Hold Time of 180 (RFC 1163 section 4.2)."""
    return msg(1, struct.pack('!BHHB', version, 65001, 180, code) + auth, marker=marker)


def open3(*, version: int = 3, ident: int = 0x0A000001, code: int = 0, auth: bytes = b'',
          marker: bytes = MARKER) -> bytes:
    """A BGP-3 OPEN as :func:`open2` builds one, of BGP Identifier ``ident`` (RFC 1267 section 4.2)."""
    return msg(1, struct.pack('!BHHIB', version, 65001, 180, ident, code) + auth, marker=marker)


def short(whole: bytes, fixed: int) -> 'list[bytes]':
    """``whole`` up to each Length short of the ``fixed`` octets of its Type's fixed fields."""
    return [msg(whole[18], whole[19:19 + size]) for size in range(fixed)]


def frame(raw: bytes) -> bytes:
    """``raw`` to TCP port 179 in an IPv4 datagram declaring all of it."""
    return wire.ipv4(wire.tcp(raw, seq=1, ack=1, dport=179), proto=6)


@contextlib.contextmanager
def port_179_to(version: int) -> 'Iterator[None]':
    """Bind TCP port 179 to the member of ``version``, as the base gives octets ``BGPv4`` unless ``version``
    names another."""
    from unittest import mock

    from pcapkit.corekit.module import ModuleDescriptor
    from pcapkit.protocols.transport.tcp.protocol import TCP

    member = ModuleDescriptor(f'pcapkit.protocols.application.bgpv{version}.protocol', f'BGPv{version}')
    with mock.patch.dict(TCP.__proto__, {179: member}):
        yield


KEEPALIVE = msg(4)
#: A BGP-4 OPEN of no Optional Parameters (RFC 4271 section 4.2).
OPEN4 = msg(1, struct.pack('!BHHIB', 4, 65001, 180, 0x0A000001, 0))
#: A BGP-2 or BGP-3 UPDATE, which no BGP-4 parser reads (RFC 1163 and RFC 1267,
#: section 4.3).
UPDATE = msg(2, bytes.fromhex('0007' '40010100' '400200') + bytes((192, 0, 2, 0)))
NOTIFICATION = msg(3, bytes((6, 0)))
MIMICS = (None, 'wireshark', 'dpkt', 'scapy')
ZERO_MARKER = 'invalid marker: ' + '00' * 16


def notification(code: int, subcode: int = 0, data: bytes = b'') -> bytes:
    """A NOTIFICATION (RFC 1163 section 4.5)."""
    return msg(3, bytes((code, subcode)) + data)


class Refused(str):
    """The outcome of a parse refused, by its message."""


def outcomes(unset: 'Outcome', *, wireshark: 'Optional[Outcome]' = None,
             scapy: 'Optional[Outcome]' = None) -> 'dict[Optional[str], Outcome]':
    """The outcome under each value of ``PCAPKIT_MIMIC``: DPKT's as unset, another's as unset if not given."""
    return {None: unset, 'wireshark': unset if wireshark is None else wireshark, 'dpkt': unset,
            'scapy': unset if scapy is None else scapy}


#: Each message both members read alike, and its outcome under each value of
#: ``PCAPKIT_MIMIC``: the warnings of its parse, or its parse :class:`Refused` (RFC 1163
#: and RFC 1267, sections 4.1, 4.4, 4.5 and 6.1 to 6.4).
CASES = (
    ('keepalive', KEEPALIVE, outcomes(())),
    # Wireshark and Scapy find no message there; the RFCs require an OPEN's alone to be all ones.
    ('keepalive of a marker not all ones', msg(4, marker=ZEROS),
     outcomes((), wireshark=Refused(ZERO_MARKER), scapy=Refused(ZERO_MARKER))),
    # Wireshark flags the Length of a KEEPALIVE, an OPEN and a Type 6 message alone; Scapy none.
    ('keepalive of 20', msg(4, b'\x00'), outcomes(('[Type 4] invalid length: 20',), scapy=())),
    ('type 6 of 4099', msg(6, bytes(4080)),
     outcomes(('invalid message type: 6', '[Type 6] invalid length: 4099'),
              wireshark=('[Type 6] invalid length: 4099',), scapy=())),
    ('update of 4099', msg(2, bytes(4080)), outcomes(('[Type 2] invalid length: 4099',), wireshark=(), scapy=())),
    # Neither flags a Type.
    ('type 0', msg(0), outcomes(('invalid message type: 0',), wireshark=(), scapy=())),
    ('type 5', msg(5, bytes.fromhex('00010001')), outcomes(('invalid message type: 5',), wireshark=(), scapy=())),
    # No layout is known past these.
    ('header cut', KEEPALIVE[:18], outcomes(Refused('invalid format: 18 octet(s) for the header'))),
    ('length below 19', msg(4, length=18) + b'\x00', outcomes(Refused('invalid length: 18'))),
    ('length past the octets', msg(4, length=40), outcomes(Refused('length 40 past the 19 octet(s) on the wire'))),
    ('update short of its fixed fields', short(UPDATE, 2)[-1], outcomes(Refused('[Type 2] invalid length: 20'))),
    ('notification short of its fixed fields', short(NOTIFICATION, 2)[-1],
     outcomes(Refused('[Type 3] invalid length: 20'))),
    ('notification of no error', msg(3), outcomes(Refused('[Type 3] invalid length: 19'))),
    ('open of no fields', msg(1), outcomes(Refused('[Type 1] invalid length: 19'))),
    # A NOTIFICATION by its fields, whose checks no engine makes, as they read it as BGP-4's.
    ('cease', notification(6), outcomes(())),
    ('as routing loop, of its attribute', notification(3, 7, bytes.fromhex('400204fde9fdea')), outcomes(())),
    ('header error unspecific', notification(1), outcomes(())),
    ('bad message type', notification(1, 3, b'\x05'), outcomes(())),
    ('error code 0', notification(0), outcomes(('[Type 3] invalid error code: 0',))),
    ('error code 7', notification(7, 1), outcomes(('[Type 3] invalid error code: 7',))),
    ('header subcode 4', notification(1, 4), outcomes(('[Type 3] invalid error subcode: 4',))),
    ('open subcode 6', notification(2, 6), outcomes(('[Type 3] invalid error subcode: 6',))),
    ('update subcode 11', notification(3, 11), outcomes(('[Type 3] invalid error subcode: 11',))),
    ('hold timer expired subcode 1', notification(4, 1), outcomes(('[Type 3] invalid error subcode: 1',))),
    # The Type past its header kept as raw octets.
    ('update', UPDATE, outcomes(())),
)

#: Each member's own messages, as :data:`CASES` holds them: its OPEN, and the OPEN
#: Message Error subcodes of a NOTIFICATION (RFC 1163 and RFC 1267, sections 4.2,
#: 4.5, 6.1 and 6.2).
OWN = {
    2: (
        ('open of a marker not all ones', open2(marker=ZEROS),
         outcomes((f'[Type 1] {ZERO_MARKER}',), wireshark=Refused(f'[Type 1] {ZERO_MARKER}'),
                  scapy=Refused(f'[Type 1] {ZERO_MARKER}'))),
        ('open of 4099', open2(code=1, auth=bytes(4074)),
         outcomes(('[Type 1] invalid length: 4099', '[Type 1] unsupported Authentication Code: 1'),
                  scapy=('[Type 1] unsupported Authentication Code: 1',))),
        ('open short of its fixed fields', short(open2(), 6)[-1], outcomes(Refused('[Type 1] invalid length: 24'))),
        ('open of version 3', open2(version=3), outcomes(Refused('[Type 1] unsupported version: 3'))),
        ('open of version 4', open2(version=4), outcomes(Refused('[Type 1] unsupported version: 4'))),
        # An OPEN by its fields, whose checks no engine makes either.
        ('open', open2(), outcomes(())),
        ('open of an authentication code', open2(code=1, auth=b'ab'),
         outcomes(('[Type 1] unsupported Authentication Code: 1',))),
        ('open of authentication data', open2(auth=b'ab'),
         outcomes(('[Type 1] 2 octet(s) of Authentication Data, with no Authentication Code',))),
        ('authentication failure', notification(2, 4), outcomes(())),
        ('open subcode 5', notification(2, 5), outcomes(('[Type 3] invalid error subcode: 5',))),
    ),
    3: (
        ('open of a marker not all ones', open3(marker=ZEROS),
         outcomes((f'[Type 1] {ZERO_MARKER}',), wireshark=Refused(f'[Type 1] {ZERO_MARKER}'),
                  scapy=Refused(f'[Type 1] {ZERO_MARKER}'))),
        ('open of 4099', open3(code=1, auth=bytes(4070)),
         outcomes(('[Type 1] invalid length: 4099', '[Type 1] unsupported Authentication Code: 1'),
                  scapy=('[Type 1] unsupported Authentication Code: 1',))),
        ('open short of its fixed fields', short(open3(), 10)[-1], outcomes(Refused('[Type 1] invalid length: 28'))),
        ('open of version 2', open3(version=2), outcomes(Refused('[Type 1] unsupported version: 2'))),
        ('open of version 4', OPEN4, outcomes(Refused('[Type 1] unsupported version: 4'))),
        # An OPEN by its fields, whose checks no engine makes but of its BGP Identifier, which
        # each reads silently where BGP-4 lays its own out.
        ('open', open3(), outcomes(())),
        ('open of an authentication code', open3(code=1, auth=b'ab'),
         outcomes(('[Type 1] unsupported Authentication Code: 1',))),
        ('open of authentication data', open3(auth=b'ab'),
         outcomes(('[Type 1] 2 octet(s) of Authentication Data, with no Authentication Code',))),
        ('identifier of class B', open3(ident=0xAC100001), outcomes(())),
        ('identifier of class C', open3(ident=0xC0000201), outcomes(())),
        ('identifier of host 0', open3(ident=0x0A000000),
         outcomes(('[Type 1] BGP Identifier is no host address: 10.0.0.0',), wireshark=(), scapy=())),
        ('identifier of a class C broadcast', open3(ident=0xC00002FF),
         outcomes(('[Type 1] BGP Identifier is no host address: 192.0.2.255',), wireshark=(), scapy=())),
        ('identifier of network 0', open3(ident=0x00000001),
         outcomes(('[Type 1] BGP Identifier is no host address: 0.0.0.1',), wireshark=(), scapy=())),
        ('identifier of network 127', open3(ident=0x7F000001),
         outcomes(('[Type 1] BGP Identifier is no host address: 127.0.0.1',), wireshark=(), scapy=())),
        ('identifier of class E', open3(ident=0xF0000001),
         outcomes(('[Type 1] BGP Identifier is no host address: 240.0.0.1',), wireshark=(), scapy=())),
        ('bad bgp identifier', notification(2, 3), outcomes(())),
        ('authentication failure', notification(2, 5), outcomes(())),
    ),
}
#: Each member's OPEN builder, and the octets of its OPEN's fixed fields as it reads them.
OPENERS = {2: (open2, 6), 3: (open3, 10)}

#: The warning a construction makes rather than refuses (#3359): an Authentication
#: Code, whose mechanism lies outside the RFCs (RFC 1163 and RFC 1267, section 4.2).
ANOMALOUS = re.compile(r'unsupported Authentication Code: \d+$')

#: The fields of the OPEN :func:`open2` builds.
OPEN = {'my_as': 65001, 'hold_time': 180}
#: The fields of the OPEN :func:`open3` builds.
OPEN3 = {**OPEN, 'bgp_identifier': 0x0A000001}


def segment(payload: bytes, srcport: int = 40000, dstport: int = 179) -> bytes:
    """A TCP segment carrying ``payload``, with no options."""
    return struct.pack('!HHIIBBHHH', srcport, dstport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


class ClassfulTestCase(unittest.TestCase):
    """Shared assertions, on the member of :attr:`version`."""

    #: The Version of the member the assertions run on.
    version = 2

    @property
    def member(self) -> 'Any':
        """The member of :attr:`version`."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        return {2: BGPv2, 3: BGPv3}[self.version]

    def assertOutcome(self, raw: bytes, expected: 'Outcome') -> None:  # pylint: disable=invalid-name
        """Check ``raw`` reads, rebuilds and builds from its fields as ``expected`` has it."""
        from pcapkit.utilities.exceptions import ProtocolError

        klass, alias = self.member, f'BGP-{self.version}'
        if isinstance(expected, Refused):
            with self.assertRaises(ProtocolError) as caught:
                klass(raw)
            self.assertEqual(str(caught.exception), f'{alias}: {expected}')
            return
        messages = tuple(f'{alias}: {message}' for message in expected)
        with collect_protocol_warnings() as parsed:
            layer = klass(raw)
        self.assertEqual((layer.data, tuple(parsed)), (raw, messages))
        for data in (layer.info, layer.info.to_dict()):
            with collect_protocol_warnings() as rebuilt:
                octets = klass.from_data(data).data
            self.assertEqual((octets, tuple(rebuilt)), (raw, messages))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            fields = klass._make_data(layer.info)  # pylint: disable=protected-access
        if all(ANOMALOUS.search(message) for message in messages):
            with collect_protocol_warnings() as built:
                octets = klass.from_fields(**fields).data
            self.assertEqual((octets, tuple(built)), (raw, messages))
            return
        with warnings.catch_warnings(), self.assertRaises(ProtocolError) as caught:
            warnings.simplefilter('ignore')
            klass.from_fields(**fields)
        self.assertIn(str(caught.exception), messages)

    def assertMakes(self, raw: bytes, warned: tuple[str, ...] = (), **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw`` and warn ``warned``."""
        with self.subTest(raw=raw[:48].hex()), collect_protocol_warnings() as built:
            self.assertEqual(self.member.from_fields(**fields).data.hex(), raw.hex())
        self.assertEqual(built, [f'BGP-{self.version}: {message}' for message in warned])

    def assertRefuses(self, message: str, /, **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make nothing, as ``message`` says."""
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(message=message), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaises(ProtocolError) as caught:
                self.member.from_fields(**fields)
            self.assertEqual(str(caught.exception), f'BGP-{self.version}: {message}')


class ClassfulOutcomeTests(ClassfulTestCase):
    """Each case reads, rebuilds and builds as its outcome under each value of ``PCAPKIT_MIMIC`` has it.

    Wireshark and Scapy read the header of BGP-2 and BGP-3 as that of BGP-4, which
    RFC 1163 and RFC 1267 lay out alike, so its Marker, Type and Length follow them;
    DPKT dispatches no TCP port to its BGP (#3298).

    """

    def test_each_case_under_each_engine(self) -> None:
        for label, raw, expected in (*CASES, *OWN[self.version]):
            for value in MIMICS:
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertOutcome(raw, expected[value])


class BGPv3OutcomeTests(ClassfulOutcomeTests):
    """The cases on BGP-3."""

    version = 3


class ClassfulMessageTests(ClassfulTestCase):
    """Each message reads as its header, and an OPEN and a NOTIFICATION by their fields."""

    def test_an_open(self) -> None:
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        with collect_protocol_warnings():
            info = BGPv2(open2(code=1, auth=b'ab')).info
        self.assertEqual((info.marker, info.length, info.type), (MARKER, 27, MessageType.OPEN))
        message = info.message
        self.assertEqual((message.version, message.my_as, message.hold_time, message.authentication_code,
                          message.authentication_data), (2, 65001, 180, 1, b'ab'))
        info = BGPv2(UPDATE).info
        self.assertEqual((info.length, info.type, info.message), (32, MessageType.UPDATE, UPDATE[19:]))

    def test_a_notification(self) -> None:
        """Its subcodes by its code, the OPEN Message Errors BGP-2's (RFC 1163 section 4.5)."""
        from pcapkit.const.bgp.message_header_error import MessageHeaderError
        from pcapkit.const.bgpv2.error_code import ErrorCode
        from pcapkit.const.bgpv2.open_message_error import OpenMessageError
        from pcapkit.const.bgpv2.update_message_error import UpdateMessageError
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for raw, expected in ((notification(1, 2), (ErrorCode.Message_Header_Error,
                                                    MessageHeaderError.Bad_Message_Length, b'')),
                              (notification(2, 3, b'x'), (ErrorCode.OPEN_Message_Error,
                                                          OpenMessageError.Unsupported_Authentication_Code, b'x')),
                              (notification(3, 7), (ErrorCode.UPDATE_Message_Error,
                                                    UpdateMessageError.AS_Routing_Loop, b'')),
                              (notification(4), (ErrorCode.Hold_Timer_Expired, 0, b''))):
            with self.subTest(raw=raw.hex()):
                message = BGPv2(raw).info.message
                self.assertEqual((message.code, message.subcode, message.data), expected)

    def test_a_capture_cut_reads_short(self) -> None:
        """Given the Length the frame holds, a cut message keeps the octets captured; on its
        own, the data ends the wire, and it is refused (#3835, #3842)."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for klass, opener in ((BGPv2, open2()), (BGPv3, open3())):
            for raw in (opener, msg(2, bytes.fromhex('0000')), notification(6)):
                body = raw[19:]
                for keep in range(len(body)):
                    with self.subTest(member=klass.__name__, type=raw[18], keep=keep):
                        with collect_protocol_warnings() as parsed:
                            layer = klass(raw[:19 + keep], len(raw))
                            rebuilt = [klass.from_data(data).data for data in (layer.info, layer.info.to_dict())]
                        self.assertEqual(parsed, [])
                        self.assertEqual((layer.data, layer.info.length, layer.info['__short_read__']),
                                         (raw[:19 + keep], len(raw), ('message', keep)))
                        self.assertEqual(layer.info.message, body[:keep] + bytes(len(body) - keep))
                        self.assertEqual(rebuilt, [raw[:19 + keep]] * 2)
                        with self.assertRaises(ProtocolError) as caught:
                            klass(raw[:19 + keep])
                        self.assertEqual(str(caught.exception),
                                         f'{layer.alias}: length {len(raw)} past the {19 + keep} octet(s) on the wire')

    def test_a_cut_open_of_another_version(self) -> None:
        """Is refused as a whole one is, once the capture holds its Version (#3234, #3842)."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for klass, own in ((BGPv2, 2), (BGPv3, 3)):
            for version in sorted({1, 2, 3, 4} - {own}):
                raw = OPENERS[own][0](version=version)
                for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
                    with self.subTest(member=own, version=version, keep=keep, mimic=value), mimic(value):
                        if not keep:
                            self.assertEqual(klass(raw[:19], len(raw)).info['__short_read__'], ('message', 0))
                            continue
                        with self.assertRaises(ProtocolError) as caught:
                            klass(raw[:19 + keep], len(raw))
                        self.assertEqual(str(caught.exception), f'BGP-{own}: [Type 1] unsupported version: {version}')


class ClassfulFrameTests(ClassfulTestCase):
    """A message opening a TCP segment the capture cuts inside its frame (#3842)."""

    def parse(self, raw: bytes, keep: int) -> 'tuple[Any, list[str]]':
        """``raw`` to TCP port 179, its frame cut ``keep`` octets past its header, and its parse's
        warnings, which each rebuild repeats."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        packet = frame(raw)
        cut = packet[:len(packet) - len(raw) + 19 + keep]
        with port_179_to(self.version):
            with collect_protocol_warnings() as parsed:
                ipv4 = IPv4(cut, len(cut))
            with collect_protocol_warnings() as again:
                rebuilt = [IPv4.from_data(data).data for data in (ipv4.info, ipv4.info.to_dict())]
        self.assertEqual((rebuilt, again), ([cut] * 2, parsed * 2))
        return ipv4, parsed

    def assertRaw(self, raw: bytes, keep: int, error: str) -> None:  # pylint: disable=invalid-name
        """Check the TCP payload of ``raw`` cut ``keep`` octets past its header is kept ``Raw``, with ``error``."""
        ipv4, parsed = self.parse(raw, keep)
        self.assertEqual((str(ipv4.protochain), str(ipv4.payload.payload.info.error), parsed),
                         ('IPv4:TCP:Raw', f'BGP-{self.version}: {error}', []))

    def test_a_capture_cut_reads_short(self) -> None:
        opener, _ = OPENERS[self.version]
        for raw, keep, value in ((raw, keep, value) for raw in (opener(), UPDATE, NOTIFICATION)
                                 for keep in range(len(raw) - 19) for value in MIMICS):
            with self.subTest(type=raw[18], keep=keep, mimic=value), mimic(value):
                ipv4, parsed = self.parse(raw, keep)
                bgp = ipv4.payload.payload
                self.assertEqual((str(ipv4.protochain), parsed), (f'IPv4:TCP:BGP-{self.version}', []))
                self.assertEqual((bgp.info['__short_read__'], bgp.info.message),
                                 (('message', keep), raw[19:19 + keep] + bytes(len(raw) - 19 - keep)))

    def test_a_length_short_of_the_fixed_fields(self) -> None:
        """Is refused, cut or whole, as BGP-4 refuses it: only the octets past a cut are the short read's."""
        opener, fixed = OPENERS[self.version]
        for raw in (*short(opener(), fixed), *short(UPDATE, 2), *short(NOTIFICATION, 2)):
            for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
                with self.subTest(type=raw[18], length=len(raw), keep=keep, mimic=value), mimic(value):
                    self.assertRaw(raw, keep, f'[Type {raw[18]}] invalid length: {len(raw)}')

    def test_a_cut_open_of_a_marker_not_all_ones(self) -> None:
        """Warns, cut or whole, as the header the capture holds carries its Marker and Type;
        Wireshark and Scapy find no message there."""
        raw = OPENERS[self.version][0](marker=ZEROS)
        alias = f'BGP-{self.version}'
        for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
            with self.subTest(keep=keep, mimic=value), mimic(value):
                if value in ('wireshark', 'scapy'):
                    self.assertRaw(raw, keep, f'[Type 1] {ZERO_MARKER}')
                    continue
                ipv4, parsed = self.parse(raw, keep)
                self.assertEqual((str(ipv4.protochain), parsed),
                                 (f'IPv4:TCP:{alias}', [f'{alias}: [Type 1] {ZERO_MARKER}']))

    def test_a_cut_open_of_another_version(self) -> None:
        """Is refused as a whole one is, once the capture holds its Version (#3234)."""
        for version in sorted({1, 2, 3, 4} - {self.version}):
            raw = OPENERS[self.version][0](version=version)
            for keep, value in ((keep, value) for keep in range(1, len(raw) - 18) for value in MIMICS):
                with self.subTest(version=version, keep=keep, mimic=value), mimic(value):
                    self.assertRaw(raw, keep, f'[Type 1] unsupported version: {version}')


class BGPv3FrameTests(ClassfulFrameTests):
    """The frames on BGP-3."""

    version = 3


class ClassfulMakeTests(ClassfulTestCase):
    """Fields make each message, as :meth:`make` documents them."""

    def test_the_defaults(self) -> None:
        """A KEEPALIVE, an OPEN of Version 2, a NOTIFICATION of Cease; an UPDATE refuses no octets past the header."""
        self.assertMakes(KEEPALIVE)
        self.assertMakes(msg(1, bytes((2, 0, 0, 0, 0, 0))), type=1)
        self.assertMakes(notification(6), type=3)
        self.assertRefuses('[Type 2] invalid length: 19', type=2)

    def test_messages(self) -> None:
        self.assertMakes(open2(), type=1, message=OPEN)
        self.assertMakes(open2(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',),
                         type=1, message={**OPEN, 'authentication_code': 1, 'authentication_data': b'ab'})
        self.assertMakes(open2(), type=1, message=open2()[19:])
        self.assertMakes(ZEROS + UPDATE[16:], marker=ZEROS, type=2, message=bytearray(UPDATE[19:]))
        self.assertMakes(notification(3, 7, b'x'), type=3, message={'code': 3, 'subcode': 7, 'data': b'x'})
        self.assertMakes(KEEPALIVE + KEEPALIVE, total_length=19, payload=KEEPALIVE)

    def test_a_member_or_an_integer(self) -> None:
        from pcapkit.const.bgpv2.error_code import ErrorCode
        from pcapkit.const.bgpv2.message_type import MessageType

        for kind in (int, lambda value: value):
            self.assertMakes(notification(4), type=kind(MessageType.NOTIFICATION),
                             message={'code': kind(ErrorCode.Hold_Timer_Expired)})

    def test_a_data_model_makes_its_message(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for raw in (open2(), notification(2, 3)):
            info = BGPv2(raw).info
            self.assertMakes(raw, type=info.type, message=info.message)

    def test_a_key_its_builder_never_reads_is_refused(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for fields, message in (
            ({'type': 1, 'message': {'hold': 1}}, "[Type 1] unexpected keyword(s): 'hold' (did you mean 'hold_time'?)"),
            ({'type': 1, 'message': {'bgp_identifier': 1}}, "[Type 1] unexpected keyword(s): 'bgp_identifier'"),
            ({'type': 4, 'message': {'x': 1}}, "[Type 4] unexpected keyword(s): 'x'"),
            ({'type': 3, 'message': {'error': 1}}, "[Type 3] unexpected keyword(s): 'error'"),
        ):
            with self.subTest(message=message), self.assertRaises(UnexpectedKeyword) as caught:
                BGPv2.from_fields(**fields)
            self.assertEqual(str(caught.exception), f'BGP-2: {message}')

    def test_what_does_not_fit_is_refused(self) -> None:
        for message, fields in (
            (f'invalid marker: must be 16 octets, not {MARKER[:15]!r}', {'marker': MARKER[:15]}),
            ("invalid type: 'OPEN'", {'type': 'OPEN'}),
            ('invalid type: 256', {'type': 256}),
            ('length 20 is not the 19 octet(s) of the message', {'total_length': 20}),
            ('invalid length: 65536', {'total_length': 65536}),
            ("[Type 2] invalid message: 'x'", {'type': 2, 'message': 'x'}),
            ('invalid message type: 5', {'type': 5}),
            ('[Type 4] invalid length: 20', {'type': 4, 'message': b'\x00'}),
            (f'[Type 1] {ZERO_MARKER}', {'marker': ZEROS, 'type': 1, 'message': open2()[19:]}),
            ('[Type 1] unsupported version: 4', {'type': 1, 'message': open2(version=4)[19:]}),
            ('invalid [Type 1] version: 256', {'type': 1, 'message': {'version': 256}}),
            ('invalid [Type 1] My Autonomous System: 65536', {'type': 1, 'message': {'my_as': 65536}}),
            ('invalid [Type 1] Hold Time: -1', {'type': 1, 'message': {'hold_time': -1}}),
            ('invalid [Type 1] Authentication Code: 256', {'type': 1, 'message': {'authentication_code': 256}}),
            ("[Type 1] Authentication Data invalid: 'x'", {'type': 1, 'message': {'authentication_data': 'x'}}),
            ('[Type 1] unsupported version: 3', {'type': 1, 'message': {'version': 3}}),
            ('[Type 1] invalid length: 20', {'type': 1, 'message': b'\x02'}),
            ("invalid [Type 3] error code: 'Cease'", {'type': 3, 'message': {'code': 'Cease'}}),
            ('invalid [Type 3] error code: 256', {'type': 3, 'message': {'code': 256}}),
            ('invalid [Type 3] error subcode: 256', {'type': 3, 'message': {'subcode': 256}}),
            ("[Type 3] data invalid: 'x'", {'type': 3, 'message': {'data': 'x'}}),
        ):
            self.assertRefuses(message, **fields)


class ClassfulDispatchTests(ClassfulTestCase):
    """The base gives an OPEN the member of its Version, and another message the member a context names."""

    def test_an_open_gives_the_member_of_its_version(self) -> None:
        """And each message after it in the segment, whatever the context (RFC 1163 and RFC 1267, section 7)."""
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for raw, klass in ((open2(), BGPv2), (open3(), BGPv3), (OPEN4, BGPv4)):
            for context in (None, *(BGPContext(version=version) for version in (2, 3, 4))):
                with self.subTest(member=klass.__name__, context=context):
                    layer = BGP(raw + KEEPALIVE, context=context)
                    self.assertEqual((type(layer), type(layer.payload)), (klass, klass))
                    self.assertEqual(BGP.from_data(layer.info).data, raw + KEEPALIVE)

    def test_another_message_gives_the_member_its_context_names(self) -> None:
        """Else BGPv4, as a BGP-4 capture holding no OPEN is read."""
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for version, klass in ((None, BGPv4), (2, BGPv2), (3, BGPv3), (4, BGPv4)):
            context = BGPContext(version=version)
            for given in (context, {'BGP': context}, {'BGP-3': context}, {'BGP-4': context}, [context]):
                with self.subTest(version=version, given=given):
                    layer = BGP(notification(6) + KEEPALIVE, context=given)
                    self.assertEqual((type(layer), type(layer.payload), layer.data),
                                     (klass, klass, notification(6) + KEEPALIVE))
        layer = BGP(UPDATE, context=BGPContext(version=2))
        self.assertEqual((type(layer), BGP.from_data(layer.info).data), (BGPv2, UPDATE))
        with self.assertRaisesRegex(ProtocolError, r'^BGP-4: '):
            BGP(UPDATE)

    def test_the_version_keyword_over_both(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertIs(type(BGP(UPDATE, version=2, context=BGPContext(version=4))), BGPv2)
        with self.assertRaisesRegex(ProtocolError, r'^BGP-2: \[Type 1\] unsupported version: 4$'):
            BGP(OPEN4, version=2)
        with self.assertRaisesRegex(ProtocolError, r'^BGP-3: \[Type 1\] invalid length: 25$'):
            BGP(open2(), version=3)

    def test_a_version_of_no_member_is_refused(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.utilities.exceptions import ProtocolError

        for version in (0, 1, 5, 255):
            with self.subTest(open_version=version), self.assertRaises(ProtocolError) as caught:
                BGP(open2(version=version))
            self.assertEqual(str(caught.exception), f'BGP: invalid version: {version}')
        for version in (1, 5, True, '2', 2.0):
            with self.subTest(context_version=version), self.assertRaises(ProtocolError) as caught:
                BGPContext(version=version)  # type: ignore[arg-type]
            self.assertEqual(str(caught.exception), f'BGP: invalid version: {version!r}')
        self.assertEqual((BGPContext(version=2).version, BGPContext(version=3).version), (2, 3))


class ClassfulChainTests(ClassfulTestCase):
    """Further messages in a segment are further layers of the member (#2536)."""

    def test_tcp_port_179(self) -> None:
        """As the receiver's port or the sender's (RFC 1163 section 2)."""
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for ports in ((40000, 179), (179, 40000)):
            with self.subTest(ports=ports):
                tcp = TCP(segment(open2() + KEEPALIVE, *ports))
                self.assertEqual(str(tcp.protochain), 'TCP:BGP-2:BGP-2')
                self.assertEqual((type(tcp.payload), type(tcp.payload.payload)), (BGPv2, BGPv2))
                self.assertEqual(TCP.from_data(tcp.info).data, tcp.data)
        for name in ('BGP', 'BGP-2', 'BGPv2', BGPv2):
            self.assertIs(tcp[name], tcp.payload)
        self.assertEqual([name in tcp for name in ('BGP-2', 'BGP-4', 'BGPv2', 'BGPv4')], [True, False, True, False])
        tcp = TCP(segment(UPDATE), context=BGPContext(version=2))
        self.assertEqual(str(tcp.protochain), 'TCP:BGP-2')

    def test_a_capture_cut_inside_a_frame(self) -> None:
        """Reads short, an OPEN by the Version it holds, another message by the context (#3842)."""
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for version, opener in ((2, open2()), (3, open3())):
            context = BGPContext(version=version)
            for raw, given, start in ((opener, None, 1), (UPDATE, context, 0), (notification(6), {'BGP': context}, 0)):
                packet = frame(raw)
                for keep in range(start, len(raw) - 19):
                    cut = packet[:len(packet) - len(raw) + 19 + keep]
                    with self.subTest(version=version, type=raw[18], keep=keep):
                        with collect_protocol_warnings() as parsed:
                            ipv4 = IPv4(cut, len(cut), context=given)
                            rebuilt = [IPv4.from_data(data).data for data in (ipv4.info, ipv4.info.to_dict())]
                        bgp = ipv4.payload.payload
                        self.assertEqual((str(ipv4.protochain), parsed, rebuilt),
                                         (f'IPv4:TCP:BGP-{version}', [], [cut] * 2))
                        self.assertEqual((bgp.info['__short_read__'], bgp.info.message),
                                         (('message', keep), raw[19:19 + keep] + bytes(len(raw) - 19 - keep)))

    def test_messages_in_one_segment(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        raw = open2() + UPDATE + notification(6) + KEEPALIVE
        layer = BGPv2(raw)
        self.assertEqual(str(layer.protochain), 'BGP-2:BGP-2:BGP-2:BGP-2')
        self.assertEqual((layer.data, BGPv2.from_data(layer.info).data), (raw, raw))

    def test_what_opens_no_whole_message_stays_raw(self) -> None:
        """Unread, so with no error, as a further message the member refuses has."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for tail in (KEEPALIVE[:5], KEEPALIVE[:18], msg(4, length=40)):
            with self.subTest(tail=tail.hex()):
                layer = BGPv2(UPDATE + tail)
                self.assertEqual((str(layer.protochain), layer.payload.data, layer.payload.info.error),
                                 ('BGP-2:Raw', tail, None))
                self.assertEqual(BGPv2.from_data(layer.info).data, UPDATE + tail)

    def test_a_further_message_refused_keeps_its_error(self) -> None:
        """Even an OPEN of another version, which the member refuses."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for tail, message in ((msg(4, length=18) + bytes(3), 'invalid length: 18'),
                              (OPEN4, '[Type 1] unsupported version: 4')):
            with self.subTest(message=message):
                layer = BGPv2(KEEPALIVE + tail)
                self.assertEqual((str(layer.protochain), layer.payload.info.error), ('BGP-2:Raw', f'BGP-2: {message}'))

    def test_a_marker_after_another(self) -> None:
        """As unset under Wireshark too, whose dissect_bgp_pdu flags it, the first message's refused."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        for version, klass in ((2, BGPv2), (3, BGPv3)):
            alias = f'BGP-{version}'
            for tail, warned in ((msg(4, marker=ZEROS), []),
                                 (OPENERS[version][0](marker=ZEROS), [f'{alias}: [Type 1] {ZERO_MARKER}'])):
                raw = KEEPALIVE + tail
                for value in MIMICS:
                    chain = f'{alias}:Raw' if value == 'scapy' else f'{alias}:{alias}'
                    expected = [] if value == 'scapy' else warned
                    with self.subTest(version=version, type=tail[18], mimic=value), mimic(value):
                        with collect_protocol_warnings() as parsed:
                            layer = klass(raw)
                        with collect_protocol_warnings() as rebuilt:
                            octets = klass.from_data(layer.info).data
                        self.assertEqual((str(layer.protochain), parsed, octets, rebuilt),
                                         (chain, expected, raw, expected))

    def test_a_stop_at_the_layer(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for kwargs in ({'layer': 'Application'}, {'protocol': 'BGP'}, {'protocol': BGPv2}):
            with self.subTest(**kwargs):
                self.assertEqual(str(BGPv2(UPDATE + KEEPALIVE, **kwargs).protochain), 'BGP-2:Raw')

    def test_an_extraction_takes_the_version(self) -> None:
        """Of the messages but an OPEN, which are read as BGP-4 without one."""
        import pcapkit
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-bgp-')
        self.addCleanup(tmpdir.cleanup)
        name = os.path.join(tmpdir.name, 'bgp.pcap')
        with open(name, 'wb') as file:
            file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for index, payload in enumerate((UPDATE, KEEPALIVE)):
                tcp = segment(payload)
                header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), index, 0, 64, 6, 0,
                                     bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
                packet = bytes(12) + b'\x08\x00' + header + tcp
                file.write(struct.pack('<IIII', index, 0, len(packet), len(packet)) + packet)
        for context, chains in ((None, ('TCP:Raw', 'TCP:BGP-4')), (BGPContext(version=2), ('TCP:BGP-2',) * 2),
                                ({'BGP': BGPContext(version=3)}, ('TCP:BGP-3',) * 2)):
            with self.subTest(context=context), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extraction = pcapkit.extract(fin=name, store=True, engine='default', verbose=False, context=context)
                self.addCleanup(close_extractor, extraction)
                self.assertEqual(tuple(str(each.protochain) for each in extraction.frame),
                                 tuple(f'Ethernet:IPv4:{chain}' for chain in chains))


class ClassfulProtocolTests(ClassfulTestCase):
    """The member's own names, and the family it joins."""

    def test_its_names(self) -> None:
        """As Appendix 3 of RFC 1267 names it; ``id()`` the name RFC 1163 gives it."""
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        layer = BGPv2(open2())
        self.assertTrue(issubclass(BGPv2, BGP))
        self.assertEqual((layer.name, layer.alias, BGPv2.id(), layer.info_name),
                         ('Border Gateway Protocol', 'BGP-2', ('BGP',), 'bgp'))
        self.assertEqual((layer.length, layer.type, layer.__length_hint__()), (25, MessageType.OPEN, 19))


class BGPv3Tests(ClassfulTestCase):
    """BGP-3's own: its OPEN, the OPEN Message Errors of a NOTIFICATION, and its names."""

    version = 3

    def test_an_open_and_a_notification(self) -> None:
        """An OPEN by its fields, and a NOTIFICATION's subcodes by BGP-3's tables (RFC 1267 section 4.5)."""
        from pcapkit.const.bgpv2.error_code import ErrorCode
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.const.bgpv3.open_message_error import OpenMessageError
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        info = BGPv3(open3()).info
        self.assertEqual((info.marker, info.length, info.type), (MARKER, 29, MessageType.OPEN))
        message = info.message
        self.assertEqual((message.version, message.my_as, message.hold_time, message.bgp_identifier,
                          message.authentication_code, message.authentication_data),
                         (3, 65001, 180, 0x0A000001, 0, b''))
        message = BGPv3(notification(2, 3, b'x')).info.message
        self.assertEqual((message.code, message.subcode, message.data),
                         (ErrorCode.OPEN_Message_Error, OpenMessageError.Bad_BGP_Identifier, b'x'))

    def test_fields_make_each_message(self) -> None:
        """Its OPEN's default BGP Identifier of 0 is refused, as no host address (RFC 1267 section 6.2),
        and an UPDATE of none, short of its fixed fields."""
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        self.assertMakes(KEEPALIVE)
        self.assertMakes(notification(6), type=3)
        self.assertMakes(notification(2, 5, b'x'), type=3, message={'code': 2, 'subcode': 5, 'data': b'x'})
        self.assertMakes(UPDATE, type=2, message=UPDATE[19:])
        self.assertMakes(open3(), type=1, message=OPEN3)
        self.assertMakes(open3(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',),
                         type=1, message={**OPEN3, 'authentication_code': 1, 'authentication_data': b'ab'})
        self.assertMakes(open3(), type=1, message=open3()[19:])
        self.assertMakes(KEEPALIVE + KEEPALIVE, total_length=19, payload=KEEPALIVE)
        for raw in (open3(), notification(2, 3)):
            info = BGPv3(raw).info
            self.assertMakes(raw, type=info.type, message=info.message)
        self.assertRefuses('[Type 1] BGP Identifier is no host address: 0.0.0.0', type=1)
        self.assertRefuses('[Type 1] invalid length: 20', type=1, message=b'\x03')
        self.assertRefuses('[Type 2] invalid length: 19', type=2)
        self.assertRefuses('[Type 1] unsupported version: 2', type=1, message=open3(version=2)[19:])
        for message, fields in (
            ('invalid [Type 1] version: 256', {'version': 256}),
            ('invalid [Type 1] My Autonomous System: 65536', {'my_as': 65536}),
            ('invalid [Type 1] Hold Time: -1', {'hold_time': -1}),
            ("invalid [Type 1] BGP Identifier: '10.0.0.1'", {'bgp_identifier': '10.0.0.1'}),
            ('invalid [Type 1] BGP Identifier: 4294967296', {'bgp_identifier': 2 ** 32}),
            ('invalid [Type 1] Authentication Code: 256', {'authentication_code': 256}),
            ("[Type 1] Authentication Data invalid: 'x'", {'authentication_data': 'x'}),
            ('[Type 1] unsupported version: 2', {**OPEN3, 'version': 2}),
        ):
            self.assertRefuses(message, type=1, message=fields)
        with self.assertRaises(UnexpectedKeyword) as caught:
            BGPv3.from_fields(type=1, message={'identifier': 1})
        self.assertEqual(str(caught.exception),
                         "BGP-3: [Type 1] unexpected keyword(s): 'identifier' (did you mean 'bgp_identifier'?)")

    def test_in_a_segment(self) -> None:
        """At TCP port 179 (RFC 1267 section 2), each message after the first a further layer."""
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.protocols.transport.tcp.protocol import TCP

        raw = open3() + UPDATE + notification(6) + KEEPALIVE
        tcp = TCP(segment(raw))
        self.assertEqual((str(tcp.protochain), TCP.from_data(tcp.info).data), ('TCP' + ':BGP-3' * 4, tcp.data))
        for name in ('BGP', 'BGP-3', 'BGPv3', BGPv3):
            self.assertIs(tcp[name], tcp.payload)
        self.assertEqual([name in tcp for name in ('BGP-2', 'BGP-3', 'BGP-4', 'BGPv2', 'BGPv3', 'BGPv4')],
                         [False, True, False, False, True, False])
        layer = BGPv3(KEEPALIVE + open2())
        self.assertEqual((str(layer.protochain), layer.payload.info.error),
                         ('BGP-3:Raw', 'BGP-3: [Type 1] invalid length: 25'))

    def test_its_names(self) -> None:
        """As Appendix 3 of RFC 1267 names it, ``id()`` too; the base's ``id()`` names each member."""
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        layer = BGPv3(open3())
        self.assertTrue(issubclass(BGPv3, BGP))
        self.assertEqual((layer.name, layer.alias, BGPv3.id(), layer.info_name),
                         ('Border Gateway Protocol 3', 'BGP-3', ('BGP-3',), 'bgp'))
        self.assertEqual((layer.length, layer.type, layer.__length_hint__()), (29, MessageType.OPEN, 19))
        self.assertEqual((BGPv3.index_member(), BGPv3.__index__()), (AppType_TCP.bgp, 179))
        self.assertEqual(BGP.id(), ('BGP', 'BGP-3', 'BGP-4'))


if __name__ == '__main__':
    unittest.main()
