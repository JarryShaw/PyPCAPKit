# -*- coding: utf-8 -*-
"""BGP-2 and BGP-3 over TCP port 179 (#3749).

A ``BGPv2`` or ``BGPv3`` layer reads as one message, its header and the message its
Type gives, and rebuilds byte for byte, from its data model and from the fields it
is made of. The two lay their messages out alike but for the OPEN, to which BGP-3
adds a BGP Identifier (RFC 1267, Appendix 2), so each case but an OPEN's runs on
both. Their base gives an OPEN the member of its Version, and another message the
member a ``BGPContext`` names. Every octet string is built here.

"""
from __future__ import annotations

import ipaddress
import os
import re
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Optional, Union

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


def attr(flags: int, code: int, value: bytes) -> bytes:
    """A path attribute (RFC 1163 section 4.3)."""
    if flags & 0x10:
        return bytes((flags, code)) + struct.pack('!H', len(value)) + value
    return bytes((flags, code, len(value))) + value


ORIGIN = attr(0x40, 1, b'\x00')
AS_PATH = attr(0x40, 2, struct.pack('!HH', 65001, 65002))
NEXT_HOP = attr(0x40, 3, bytes((10, 0, 0, 1)))
BASE = ORIGIN + AS_PATH + NEXT_HOP
NETWORK = bytes((192, 0, 2, 0))
KEEPALIVE = msg(4)
#: A BGP-4 OPEN of no Optional Parameters (RFC 4271 section 4.2).
OPEN4 = msg(1, bytes((4,)) + struct.pack('!HHIB', 65001, 180, 0x0A000001, 0))


def update(attrs: bytes = BASE, networks: bytes = NETWORK) -> bytes:
    """An UPDATE (RFC 1163 section 4.3)."""
    return msg(2, struct.pack('!H', len(attrs)) + attrs + networks)


def extra(*attrs: bytes) -> bytes:
    """An UPDATE of the mandatory attributes, then ``attrs``."""
    return update(BASE + b''.join(attrs))


def network(*octets: int) -> bytes:
    """An UPDATE of the mandatory attributes, of the one network ``octets``."""
    return update(networks=bytes(octets))


def notification(code: int, subcode: int = 0, data: bytes = b'') -> bytes:
    """A NOTIFICATION (RFC 1163 section 4.5)."""
    return msg(3, bytes((code, subcode)) + data)


class Refused(str):
    """The outcome of a parse refused, by its message."""


def past(field: str) -> 'Refused':
    """A parse refused, as ``field`` runs past the message."""
    return Refused(f'invalid format: {field} runs past the end of the buffer')


def loose(*codes: int) -> tuple[str, ...]:
    """The warnings of the mandatory attributes ``codes`` missing."""
    return tuple(f'[Type 2] missing well-known attribute {code}' for code in codes)


#: Each message both members read alike, and its outcome: the warnings of its
#: parse, or its parse :class:`Refused` (RFC 1163 sections 4 to 6, RFC 1267
#: sections 4 to 6).
CASES = (
    # The header and the Type.
    ('keepalive', KEEPALIVE, ()),
    ('keepalive of a marker not all ones', msg(4, marker=ZEROS), ()),
    ('keepalive of 20', msg(4, b'\x00'), ('[Type 4] invalid length: 20',)),
    ('type 0', msg(0), ('invalid message type: 0',)),
    ('type 5', msg(5, bytes.fromhex('00010001')), ('invalid message type: 5',)),
    ('update of 4099', update(networks=NETWORK * 1015), ('[Type 2] invalid length: 4099',)),
    ('header cut', KEEPALIVE[:18], Refused('invalid format: 18 octet(s) for the header')),
    ('length below 19', msg(4, length=18) + b'\x00', Refused('invalid length: 18')),
    ('length past the octets', msg(4, length=40), Refused('length 40 past the 19 octet(s) on the wire')),
    # An UPDATE.
    ('update', update(), ()),
    ('update of no networks', update(networks=b''), ()),
    ('update of 35', update(ORIGIN + attr(0x40, 2, b'') + NEXT_HOP, b''), ('[Type 2] invalid length: 35',)),
    ('networks of no whole number', update(networks=NETWORK[:3]), ('[Type 2] 3 octet(s) of networks, not four each',)),
    ('networks of class A and B', update(networks=bytes((10, 0, 0, 0, 172, 16, 0, 0))), ()),
    ('a subnet', network(172, 16, 1, 0), ('[Type 2] network is no network number: 172.16.1.0',)),
    ('a host', network(192, 0, 2, 1), ('[Type 2] network is no network number: 192.0.2.1',)),
    ('network 0', network(0, 0, 0, 0), ('[Type 2] network is no network number: 0.0.0.0',)),
    ('network 127', network(127, 0, 0, 0), ('[Type 2] network is no network number: 127.0.0.0',)),
    ('a network of class D', network(224, 0, 0, 0), ('[Type 2] network is no network number: 224.0.0.0',)),
    ('update cut', msg(2, b'\x00'), past('[Type 2] Total Path Attributes Length')),
    ('attributes past the message', msg(2, b'\x00\x10' + ORIGIN), past('[Type 2] path attributes')),
    ('attribute cut', msg(2, b'\x00\x01\x40'), past('[Type 2] attribute at octet 0')),
    ('attribute length cut', msg(2, b'\x00\x03\x50\x01\x00'), past('[Attribute 1] Attribute Length')),
    ('attribute value past', msg(2, b'\x00\x04\x40\x01\x05\x00'), past('[Attribute 1] value')),
    # Its path attributes (RFC 1163 sections 4.3 and 5).
    ('origin egp', update(attr(0x40, 1, b'\x01') + AS_PATH + NEXT_HOP), ()),
    ('origin 3', update(attr(0x40, 1, b'\x03') + AS_PATH + NEXT_HOP), ('[Attribute 1] invalid ORIGIN: 3',)),
    ('origin of 2 octets', update(attr(0x40, 1, bytes(2)) + AS_PATH + NEXT_HOP), ('[Attribute 1] invalid length: 2',)),
    ('as path empty', update(ORIGIN + attr(0x40, 2, b'') + NEXT_HOP), ()),
    ('as path of 3 octets', update(ORIGIN + attr(0x40, 2, bytes(3)) + NEXT_HOP), ('[Attribute 2] invalid length: 3',)),
    ('as routing loop', update(ORIGIN + attr(0x40, 2, struct.pack('!HHH', 1, 2, 1)) + NEXT_HOP),
     ('[Attribute 2] AS routing loop: (1, 2, 1)',)),
    ('next hop of 3 octets', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes(3))), ('[Attribute 3] invalid length: 3',)),
    ('next hop of host 0', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes((10, 0, 0, 0)))),
     ('[Attribute 3] NEXT_HOP is no host address: 10.0.0.0',)),
    ('next hop broadcast', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes((192, 0, 2, 255)))),
     ('[Attribute 3] NEXT_HOP is no host address: 192.0.2.255',)),
    ('unreachable', extra(attr(0x40, 4, b'')), ()),
    ('unreachable of a value', extra(attr(0x40, 4, b'\x00')), ('[Attribute 4] invalid length: 1',)),
    ('inter-as metric', extra(attr(0x80, 5, b'\x00\x0a')), ()),
    ('inter-as metric of 3 octets', extra(attr(0x80, 5, bytes(3))), ('[Attribute 5] invalid length: 3',)),
    ('inter-as metric transitive', extra(attr(0xC0, 5, b'\x00\x0a')), ('[Attribute 5] invalid flags: 0xc0',)),
    ('origin optional', update(attr(0xC0, 1, b'\x00') + AS_PATH + NEXT_HOP), ('[Attribute 1] invalid flags: 0xc0',)),
    ('origin not transitive', update(attr(0x00, 1, b'\x00') + AS_PATH + NEXT_HOP),
     ('[Attribute 1] invalid flags: 0x00',)),
    ('origin partial', update(attr(0x60, 1, b'\x00') + AS_PATH + NEXT_HOP), ('[Attribute 1] invalid flags: 0x60',)),
    ('unused flags', update(attr(0x41, 1, b'\x00') + AS_PATH + NEXT_HOP), ('[Attribute 1] unused flags set: 0x1',)),
    ('extended length of 1', update(attr(0x50, 1, b'\x00') + AS_PATH + NEXT_HOP),
     ('[Attribute 1] Extended Length for 1 octet(s)',)),
    ('unrecognized optional', extra(attr(0x80, 6, b'ab'), attr(0xC0, 7, b'ab'), attr(0xE0, 8, b'ab')), ()),
    ('unrecognized of 256 octets', extra(attr(0xD0, 6, bytes(256))), ()),
    ('extended length of 255', extra(attr(0xD0, 6, bytes(255))), ('[Attribute 6] Extended Length for 255 octet(s)',)),
    ('unrecognized well-known', extra(attr(0x40, 6, b'ab')), ('[Attribute 6] unrecognized well-known attribute',)),
    ('unrecognized partial', extra(attr(0xA0, 6, b'ab')), ('[Attribute 6] invalid flags: 0xa0',)),
    ('an attribute twice', update(BASE + ORIGIN), ('[Type 2] attribute 1 more than once',)),
    ('next hop missing', update(ORIGIN + AS_PATH, NETWORK * 2), loose(3)),
    ('no attributes', update(b'', NETWORK * 4), loose(1, 2, 3)),
    # A NOTIFICATION (RFC 1163 section 4.5).
    ('cease', notification(6), ()),
    ('as routing loop, of its attribute', notification(3, 7, AS_PATH), ()),
    ('header error unspecific', notification(1), ()),
    ('bad message type', notification(1, 3, b'\x05'), ()),
    ('error code 0', notification(0), ('[Type 3] invalid error code: 0',)),
    ('error code 7', notification(7, 1), ('[Type 3] invalid error code: 7',)),
    ('header subcode 4', notification(1, 4), ('[Type 3] invalid error subcode: 4',)),
    ('open subcode 6', notification(2, 6), ('[Type 3] invalid error subcode: 6',)),
    ('update subcode 11', notification(3, 11), ('[Type 3] invalid error subcode: 11',)),
    ('hold timer expired subcode 1', notification(4, 1), ('[Type 3] invalid error subcode: 1',)),
    ('notification of no error', msg(3), past('[Type 3] Error code')),
    ('notification of no subcode', msg(3, b'\x06'), past('[Type 3] Error subcode')),
)

#: Each member's own messages, as :data:`CASES` holds them: its OPEN, and the OPEN
#: Message Error subcodes of a NOTIFICATION (RFC 1163 and RFC 1267, sections 4.2,
#: 4.5 and 6.2).
OWN = {
    2: (
        ('open', open2(), ()),
        ('open of a marker not all ones', open2(marker=ZEROS), ('[Type 1] invalid marker: ' + '00' * 16,)),
        ('open of an authentication code', open2(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',)),
        ('open of authentication data', open2(auth=b'ab'),
         ('[Type 1] 2 octet(s) of Authentication Data, with no Authentication Code',)),
        ('open of version 3', open2(version=3), Refused('[Type 1] unsupported version: 3')),
        ('open of no fields', msg(1), past('[Type 1] Version')),
        ('open cut', msg(1, struct.pack('!BHH', 2, 65001, 180)), past('[Type 1] Authentication Code')),
        ('authentication failure', notification(2, 4), ()),
        ('open subcode 5', notification(2, 5), ('[Type 3] invalid error subcode: 5',)),
    ),
    3: (
        ('open', open3(), ()),
        ('open of a marker not all ones', open3(marker=ZEROS), ('[Type 1] invalid marker: ' + '00' * 16,)),
        ('open of an authentication code', open3(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',)),
        ('open of authentication data', open3(auth=b'ab'),
         ('[Type 1] 2 octet(s) of Authentication Data, with no Authentication Code',)),
        ('identifier of host 0', open3(ident=0x0A000000), ('[Type 1] BGP Identifier is no host address: 10.0.0.0',)),
        ('identifier of network 127', open3(ident=0x7F000001),
         ('[Type 1] BGP Identifier is no host address: 127.0.0.1',)),
        ('identifier of class E', open3(ident=0xF0000001), ('[Type 1] BGP Identifier is no host address: 240.0.0.1',)),
        ('open of version 2', open3(version=2), Refused('[Type 1] unsupported version: 2')),
        ('open of version 4', OPEN4, Refused('[Type 1] unsupported version: 4')),
        ('open cut', msg(1, struct.pack('!BHHI', 3, 65001, 180, 0x0A000001)), past('[Type 1] Authentication Code')),
        ('bad bgp identifier', notification(2, 3), ()),
        ('authentication failure', notification(2, 5), ()),
        ('open subcode 6', notification(2, 6), ('[Type 3] invalid error subcode: 6',)),
    ),
}

#: The warning a construction makes rather than refuses (#3359): an Authentication
#: Code, whose mechanism lies outside the RFCs (RFC 1163 section 4.2).
ANOMALOUS = re.compile(r'unsupported Authentication Code: \d+$')

#: The fields of the OPENs :func:`open2` and :func:`open3` build.
OPEN = {2: {'my_as': 65001, 'hold_time': 180}, 3: {'my_as': 65001, 'hold_time': 180, 'bgp_identifier': 0x0A000001}}
#: The fields of the mandatory attributes, as :data:`BASE` holds them.
MANDATORY = [{'type': 1, 'value': {'origin': 0}}, {'type': 2, 'value': {'asns': [65001, 65002]}},
             {'type': 3, 'value': {'address': '10.0.0.1'}}]


def segment(payload: bytes, srcport: int = 40000, dstport: int = 179) -> bytes:
    """A TCP segment carrying ``payload``, with no options."""
    return struct.pack('!HHIIBBHHH', srcport, dstport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


def member(version: int) -> 'Any':
    """The member of ``version``."""
    if version == 2:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        return BGPv2
    from pcapkit.protocols.application.bgpv3.protocol import BGPv3
    return BGPv3


class ClassfulTestCase(unittest.TestCase):
    """Shared assertions, each on the member of a version."""

    def assertOutcome(self, version: int, raw: bytes, expected: 'Outcome') -> None:  # pylint: disable=invalid-name
        """Check ``raw`` reads, rebuilds and builds from its fields as ``expected`` has it."""
        from pcapkit.utilities.exceptions import ProtocolError

        klass = member(version)
        if isinstance(expected, Refused):
            with self.assertRaises(ProtocolError) as caught:
                klass(raw)
            self.assertEqual(str(caught.exception), f'BGP-{version}: {expected}')
            return
        messages = tuple(f'BGP-{version}: {message}' for message in expected)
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
        else:
            with warnings.catch_warnings(), self.assertRaises(ProtocolError) as caught:
                warnings.simplefilter('ignore')
                klass.from_fields(**fields)
            self.assertIn(str(caught.exception), messages)

    def assertMakes(self, version: int, raw: bytes, warned: tuple[str, ...] = (),  # pylint: disable=invalid-name
                    **fields: 'Any') -> None:
        """Check ``fields`` make ``raw`` and warn ``warned``."""
        with self.subTest(version=version, raw=raw[:48].hex()), collect_protocol_warnings() as built:
            self.assertEqual(member(version).from_fields(**fields).data.hex(), raw.hex())
        self.assertEqual(built, [f'BGP-{version}: {message}' for message in warned])

    def assertRefuses(self, version: int, message: str, /, **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make nothing, as ``message`` says."""
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(version=version, message=message), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaises(ProtocolError) as caught:
                member(version).from_fields(**fields)
            self.assertEqual(str(caught.exception), f'BGP-{version}: {message}')


class ClassfulOutcomeTests(ClassfulTestCase):
    """Each case reads, rebuilds and builds alike under every value of ``PCAPKIT_MIMIC``.

    Wireshark and Scapy read every version by BGP-4's layout, and DPKT dispatches no
    TCP port to its BGP, so no engine reads these as their RFCs lay them out (#3298).

    """

    def test_each_case_under_each_engine(self) -> None:
        for version in (2, 3):
            for label, raw, expected in (*CASES, *OWN[version]):
                for value in (None, 'wireshark', 'dpkt', 'scapy'):
                    with self.subTest(version=version, case=label, mimic=value), mimic(value):
                        self.assertOutcome(version, raw, expected)


class ClassfulMessageTests(ClassfulTestCase):
    """Each message reads as its Type's format gives it."""

    def test_an_open(self) -> None:
        from pcapkit.const.bgpv2.message_type import MessageType

        info = member(2)(open2(code=1, auth=b'ab')).info
        self.assertEqual((info.marker, info.length, info.type), (MARKER, 27, MessageType.OPEN))
        message = info.message
        self.assertEqual((message.version, message.my_as, message.hold_time, message.authentication_code,
                          message.authentication_data), (2, 65001, 180, 1, b'ab'))
        message = member(3)(open3()).info.message
        self.assertEqual((message.version, message.my_as, message.hold_time, message.bgp_identifier,
                          message.authentication_code, message.authentication_data),
                         (3, 65001, 180, 0x0A000001, 0, b''))

    def test_an_update(self) -> None:
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.const.bgpv2.path_attribute import PathAttribute

        raw = update(BASE + attr(0x40, 4, b'') + attr(0x80, 5, b'\x00\x0a') + attr(0xD0, 6, bytes(256)),
                     NETWORK + bytes((10, 0, 0, 0)))
        for version in (2, 3):
            with self.subTest(version=version):
                message = member(version)(raw).info.message
                attributes = message.path_attributes
                self.assertEqual((message.total_path_attribute_length, message.networks),
                                 (286, (ipaddress.IPv4Address('192.0.2.0'), ipaddress.IPv4Address('10.0.0.0'))))
                self.assertEqual([(item.optional, item.transitive, item.partial, item.extended_length, item.unused,
                                   item.type, item.length) for item in attributes],
                                 [(False, True, False, False, 0, PathAttribute.ORIGIN, 1),
                                  (False, True, False, False, 0, PathAttribute.AS_PATH, 4),
                                  (False, True, False, False, 0, PathAttribute.NEXT_HOP, 4),
                                  (False, True, False, False, 0, PathAttribute.UNREACHABLE, 0),
                                  (True, False, False, False, 0, PathAttribute.INTER_AS_METRIC, 2),
                                  (True, True, False, True, 0, PathAttribute(6), 256)])
                self.assertEqual((attributes[0].value.origin, attributes[1].value.asns, attributes[2].value.address,
                                  attributes[3].value, attributes[4].value.value, attributes[5].value),
                                 (Origin.IGP, (65001, 65002), ipaddress.IPv4Address('10.0.0.1'), b'', 10, bytes(256)))

    def test_what_has_no_format_keeps_its_octets(self) -> None:
        """Networks of no whole number, a value of a length its Type Code does not take, and another Type."""
        for version in (2, 3):
            with self.subTest(version=version), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertEqual(member(version)(update(networks=NETWORK[:3])).info.message.networks, NETWORK[:3])
                origin = member(version)(update(attr(0x40, 1, bytes(2)) + AS_PATH + NEXT_HOP))
                self.assertEqual(origin.info.message.path_attributes[0].value, bytes(2))
                self.assertEqual(member(version)(msg(5, b'\x00\x01')).info.message, b'\x00\x01')
                self.assertEqual(member(version)(KEEPALIVE).info.message, b'')

    def test_a_notification(self) -> None:
        """Its subcodes by its code, the OPEN Message Errors each member's (RFC 1267 section 4.5)."""
        from pcapkit.const.bgp.message_header_error import MessageHeaderError
        from pcapkit.const.bgpv2.error_code import ErrorCode
        from pcapkit.const.bgpv2.open_message_error import OpenMessageError as Open2
        from pcapkit.const.bgpv2.update_message_error import UpdateMessageError
        from pcapkit.const.bgpv3.open_message_error import OpenMessageError as Open3

        for version, errors in ((2, Open2), (3, Open3)):
            for raw, expected in ((notification(1, 2), (ErrorCode.Message_Header_Error,
                                                        MessageHeaderError.Bad_Message_Length, b'')),
                                  (notification(2, 3, b'x'), (ErrorCode.OPEN_Message_Error, errors(3), b'x')),
                                  (notification(3, 7), (ErrorCode.UPDATE_Message_Error,
                                                        UpdateMessageError.AS_Routing_Loop, b'')),
                                  (notification(4), (ErrorCode.Hold_Timer_Expired, 0, b''))):
                with self.subTest(version=version, raw=raw.hex()):
                    message = member(version)(raw).info.message
                    self.assertEqual((message.code, message.subcode, message.data), expected)
        self.assertEqual((Open2(3).name, Open3(3).name), ('Unsupported_Authentication_Code', 'Bad_BGP_Identifier'))


class ClassfulMakeTests(ClassfulTestCase):
    """Fields make each message, as :meth:`make` documents them."""

    def test_the_defaults(self) -> None:
        """A KEEPALIVE, and each Type's own; BGP-3's OPEN of an identifier of 0, and an UPDATE of nothing, refused."""
        for version in (2, 3):
            self.assertMakes(version, KEEPALIVE)
            self.assertMakes(version, notification(6), type=3)
            self.assertRefuses(version, loose(1)[0], type=2)
        self.assertMakes(2, msg(1, bytes((2, 0, 0, 0, 0, 0))), type=1)
        self.assertRefuses(3, '[Type 1] BGP Identifier is no host address: 0.0.0.0', type=1)

    def test_messages(self) -> None:
        for version in (2, 3):
            own = open2 if version == 2 else open3
            self.assertMakes(version, own(), type=1, message=OPEN[version])
            self.assertMakes(version, own(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',),
                             type=1, message={**OPEN[version], 'authentication_code': 1, 'authentication_data': b'ab'})
            for networks in (['192.0.2.0'], [ipaddress.IPv4Address('192.0.2.0')], NETWORK):
                self.assertMakes(version, update(), type=2,
                                 message={'path_attributes': MANDATORY, 'networks': networks})
            self.assertMakes(version, extra(attr(0x40, 4, b''), attr(0x80, 5, b'\x00\x0a'), attr(0xC0, 6, b'ab'),
                                            attr(0xD0, 7, bytes(256))), type=2,
                             message={'path_attributes': [*MANDATORY, {'type': 4, 'value': b''},
                                                          {'type': 5, 'value': {'value': 10}},
                                                          {'type': 6, 'value': b'ab'},
                                                          {'type': 7, 'value': bytes(256)}],
                                      'networks': ['192.0.2.0'], 'total_path_attribute_length': 291})
            self.assertMakes(version, notification(3, 7, b'x'), type=3, message={'code': 3, 'subcode': 7, 'data': b'x'})
            self.assertMakes(version, KEEPALIVE + KEEPALIVE, total_length=19, payload=KEEPALIVE)

    def test_a_member_or_an_integer(self) -> None:
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.const.bgpv2.error_code import ErrorCode
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.const.bgpv2.path_attribute import PathAttribute

        raw = update(attr(0x40, 1, b'\x02') + AS_PATH + NEXT_HOP)
        for version in (2, 3):
            for kind in (int, lambda value: value):
                attributes = [{'type': kind(PathAttribute.ORIGIN), 'value': {'origin': kind(Origin.INCOMPLETE)}},
                              *MANDATORY[1:]]
                self.assertMakes(version, raw, type=kind(MessageType.UPDATE),
                                 message={'path_attributes': attributes, 'networks': ['192.0.2.0']})
                self.assertMakes(version, notification(4), type=kind(MessageType.NOTIFICATION),
                                 message={'code': kind(ErrorCode.Hold_Timer_Expired)})

    def test_a_data_model_makes_its_message(self) -> None:
        for version, raw in ((2, open2()), (3, open3()), (2, update()), (3, update()), (3, notification(2, 3))):
            info = member(version)(raw).info
            self.assertMakes(version, raw, type=info.type, message=info.message)

    def test_a_key_its_builder_never_reads_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        cases = [({'type': 1, 'message': {'hold': 1}},
                  "[Type 1] unexpected keyword(s): 'hold' (did you mean 'hold_time'?)"),
                 ({'type': 4, 'message': {'x': 1}}, "[Type 4] unexpected keyword(s): 'x'"),
                 ({'type': 2, 'message': {'nlri': []}}, "[Type 2] unexpected keyword(s): 'nlri'"),
                 ({'type': 2, 'message': {'path_attributes': [{**MANDATORY[0], 'x': 1}]}},
                  "[Attribute 1] unexpected keyword(s): 'x'"),
                 ({'type': 2, 'message': {'path_attributes': [{'type': 1, 'value': {'origin': 0, 'y': 1}}]}},
                  "[Attribute 1] unexpected keyword(s): 'y'"),
                 ({'type': 3, 'message': {'error': 1}}, "[Type 3] unexpected keyword(s): 'error'")]
        for version in (2, 3):
            for fields, message in (*cases, ({'type': 1, 'message': {'bgp_identifier': 1}},
                                             "[Type 1] unexpected keyword(s): 'bgp_identifier'")
                                    if version == 2 else ({'type': 1, 'message': {'identifier': 1}},
                                                          "[Type 1] unexpected keyword(s): 'identifier' "
                                                          "(did you mean 'bgp_identifier'?)")):
                with self.subTest(version=version, message=message), self.assertRaises(UnexpectedKeyword) as caught:
                    member(version).from_fields(**fields)
                self.assertEqual(str(caught.exception), f'BGP-{version}: {message}')

    def test_what_does_not_fit_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import FieldValueError

        def attributes(*items: 'Any') -> 'dict[str, Any]':
            return {'type': 2, 'message': {'path_attributes': list(items)}}

        cases = (
            (f'invalid marker: must be 16 octets, not {MARKER[:15]!r}', {'marker': MARKER[:15]}),
            ("invalid type: 'OPEN'", {'type': 'OPEN'}),
            ('invalid type: 256', {'type': 256}),
            ('length 20 is not the 19 octet(s) of the message', {'total_length': 20}),
            ('invalid length: 65536', {'total_length': 65536}),
            ("[Type 2] invalid message: 'x'", {'type': 2, 'message': 'x'}),
            ('invalid message type: 5', {'type': 5}),
            ('[Type 4] invalid length: 20', {'type': 4, 'message': b'\x00'}),
            ('invalid [Type 1] version: 256', {'type': 1, 'message': {'version': 256}}),
            ('invalid [Type 1] My Autonomous System: 65536', {'type': 1, 'message': {'my_as': 65536}}),
            ('invalid [Type 1] Hold Time: -1', {'type': 1, 'message': {'hold_time': -1}}),
            ('invalid [Type 1] Authentication Code: 256', {'type': 1, 'message': {'authentication_code': 256}}),
            ("[Type 1] Authentication Data invalid: 'x'", {'type': 1, 'message': {'authentication_data': 'x'}}),
            ("[Type 2] path attributes invalid: {'type': 1}", {'type': 2, 'message': {'path_attributes': {'type': 1}}}),
            ('[Type 2] path attributes invalid entry: (1,)', attributes(1)),
            ("[Type 2] invalid path attribute: {'value': b''}", attributes({'value': b''})),
            ("invalid [Type 2] attribute type: 'ORIGIN'", attributes({'type': 'ORIGIN', 'value': b''})),
            ('invalid [Type 2] attribute type: 256', attributes({'type': 256, 'value': b''})),
            ("[Attribute 1] invalid value: 'x'", attributes({'type': 1, 'value': 'x'})),
            ('[Attribute 6] invalid value: {}', attributes({'type': 6, 'value': {}})),
            ('[Attribute 1] invalid length: 2, where the value is 1 octets', attributes({**MANDATORY[0], 'length': 2})),
            ('invalid [Attribute 1] unused flags: 16', attributes({**MANDATORY[0], 'unused': 16})),
            ('invalid [Attribute 1] optional flag: 2', attributes({**MANDATORY[0], 'optional': 2})),
            ('invalid [Attribute 6] length: 65536', attributes({'type': 6, 'value': bytes(65536)})),
            ("invalid [Attribute 1] origin: 'IGP'", attributes({'type': 1, 'value': {'origin': 'IGP'}})),
            ('invalid [Attribute 1] origin: 256', attributes({'type': 1, 'value': {'origin': 256}})),
            ("[Attribute 2] AS numbers invalid: 'x'", attributes({'type': 2, 'value': {'asns': 'x'}})),
            ('invalid [Attribute 2] AS number: 65536', attributes({'type': 2, 'value': {'asns': [65536]}})),
            ('invalid [Attribute 5] value: 65536', attributes({'type': 5, 'value': {'value': 65536}})),
            ('[Type 2] total path attribute length 5 is not the 18 octet(s) of the path attributes',
             {'type': 2, 'message': {'path_attributes': MANDATORY, 'total_path_attribute_length': 5}}),
            ("[Type 2] networks invalid: '192.0.2.0'", {'type': 2, 'message': {'networks': '192.0.2.0'}}),
            ("invalid [Type 3] error code: 'Cease'", {'type': 3, 'message': {'code': 'Cease'}}),
            ('invalid [Type 3] error code: 256', {'type': 3, 'message': {'code': 256}}),
            ('invalid [Type 3] error subcode: 256', {'type': 3, 'message': {'subcode': 256}}),
            ("[Type 3] data invalid: 'x'", {'type': 3, 'message': {'data': 'x'}}),
        )
        for version in (2, 3):
            for message, fields in cases:
                self.assertRefuses(version, message, **fields)
            for name, fields in (('[Type 2] network', {'networks': ['192.0.2.300']}),
                                 ('[Attribute 3] address',
                                  {'path_attributes': [{'type': 3, 'value': {'address': 'x'}}]})):
                with self.subTest(version=version, name=name), self.assertRaisesRegex(
                        FieldValueError, rf'^BGP-{version}: {re.escape(name)}: '):
                    member(version).from_fields(type=2, message=fields)
        self.assertRefuses(2, '[Type 1] unsupported version: 3', type=1, message={'version': 3})
        self.assertRefuses(3, '[Type 1] unsupported version: 2', type=1, message={**OPEN[3], 'version': 2})
        for identifier in ('10.0.0.1', 2 ** 32):
            self.assertRefuses(3, f'invalid [Type 1] BGP Identifier: {identifier!r}', type=1,
                               message={'bgp_identifier': identifier})


class ClassfulDispatchTests(ClassfulTestCase):
    """The base gives an OPEN the member of its Version, and another message the member a context names."""

    def test_an_open_gives_the_member_of_its_version(self) -> None:
        """And each message after it in the segment (RFC 1163 and RFC 1267, section 7)."""
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for raw, klass in ((open2(), member(2)), (open3(), member(3)), (OPEN4, BGPv4)):
            for context in (None, BGPContext(version=2), BGPContext(version=3)):
                with self.subTest(member=klass.__name__, context=context):
                    layer = BGP(raw + KEEPALIVE, context=context)
                    self.assertEqual((type(layer), type(layer.payload)), (klass, klass))
                    self.assertEqual(BGP.from_data(layer.info).data, raw + KEEPALIVE)

    def test_another_message_gives_the_member_its_context_names(self) -> None:
        """Else BGPv4, as a BGP-4 capture holding no OPEN is read."""
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        raw = notification(6) + KEEPALIVE
        for version, klass in ((None, BGPv4), (2, member(2)), (3, member(3)), (4, BGPv4)):
            context = BGPContext(version=version)
            for given in (context, {'BGP': context}, {'BGP-3': context}, {'BGP-4': context}, [context]):
                with self.subTest(version=version, given=given):
                    layer = BGP(raw, context=given)
                    self.assertEqual((type(layer), type(layer.payload), layer.data), (klass, klass, raw))
        layer = BGP(update(), context=BGPContext(version=2))
        self.assertEqual((type(layer), BGP.from_data(layer.info).data), (member(2), update()))
        with self.assertRaisesRegex(ProtocolError, r'^BGP-4: \[Type 2\] Total Path Attribute Length 49152 past'):
            BGP(update())

    def test_the_version_keyword_over_both(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertIs(type(BGP(update(), version=2, context=BGPContext(version=3))), member(2))
        with self.assertRaisesRegex(ProtocolError, r'^BGP-2: \[Type 1\] unsupported version: 3$'):
            BGP(open3(), version=2)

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
        self.assertEqual(BGPContext(version=3).version, 3)


class ClassfulChainTests(ClassfulTestCase):
    """Further messages in a segment are further layers of the member (#2536)."""

    def test_tcp_port_179(self) -> None:
        """As the receiver's port or the sender's (RFC 1163 and RFC 1267, section 2)."""
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for version, raw in ((2, open2() + KEEPALIVE), (3, open3() + KEEPALIVE)):
            for ports in ((40000, 179), (179, 40000)):
                with self.subTest(version=version, ports=ports):
                    tcp = TCP(segment(raw, *ports))
                    self.assertEqual(str(tcp.protochain), f'TCP:BGP-{version}:BGP-{version}')
                    self.assertEqual((type(tcp.payload), type(tcp.payload.payload)), (member(version),) * 2)
                    self.assertEqual(TCP.from_data(tcp.info).data, tcp.data)
            tcp = TCP(segment(raw))
            for name in ('BGP', f'BGP-{version}', f'BGPv{version}', member(version)):
                self.assertIs(tcp[name], tcp.payload)
            self.assertEqual([name in tcp for name in ('BGP-2', 'BGP-3', 'BGP-4', 'BGPv2', 'BGPv3', 'BGPv4')],
                             [version == 2, version == 3, False, version == 2, version == 3, False])
        tcp = TCP(segment(update()), context=BGPContext(version=3))
        self.assertEqual(str(tcp.protochain), 'TCP:BGP-3')

    def test_messages_in_one_segment(self) -> None:
        for version, own in ((2, open2()), (3, open3())):
            with self.subTest(version=version):
                raw = own + update() + notification(6) + KEEPALIVE
                layer = member(version)(raw)
                self.assertEqual(str(layer.protochain), ':'.join([f'BGP-{version}'] * 4))
                self.assertEqual((layer.data, member(version).from_data(layer.info).data), (raw, raw))

    def test_what_opens_no_whole_message_stays_raw(self) -> None:
        for version in (2, 3):
            for tail in (KEEPALIVE[:5], KEEPALIVE[:18], msg(4, length=40)):
                with self.subTest(version=version, tail=tail.hex()):
                    layer = member(version)(update() + tail)
                    self.assertEqual((str(layer.protochain), layer.payload.data), (f'BGP-{version}:Raw', tail))
                    self.assertEqual(member(version).from_data(layer.info).data, update() + tail)

    def test_a_further_message_refused_keeps_its_error(self) -> None:
        """Even an OPEN of another version, which the member refuses."""
        for version, other, error in ((2, open3(), '[Type 1] unsupported version: 3'),
                                      (3, open2(), '[Type 1] unsupported version: 2')):
            for tail, message in ((msg(4, length=18) + bytes(3), 'invalid length: 18'), (other, error)):
                with self.subTest(version=version, message=message):
                    layer = member(version)(KEEPALIVE + tail)
                    self.assertEqual((str(layer.protochain), layer.payload.info.error),
                                     (f'BGP-{version}:Raw', f'BGP-{version}: {message}'))

    def test_a_stop_at_the_layer(self) -> None:
        for version in (2, 3):
            for kwargs in ({'layer': 'Application'}, {'protocol': 'BGP'}, {'protocol': member(version)}):
                with self.subTest(version=version, **kwargs):
                    layer = member(version)(update() + KEEPALIVE, **kwargs)
                    self.assertEqual(str(layer.protochain), f'BGP-{version}:Raw')

    def test_an_extraction_takes_the_version(self) -> None:
        """Of the messages but an OPEN, which are read as BGP-4 without one."""
        import pcapkit
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-bgp-')
        self.addCleanup(tmpdir.cleanup)
        name = os.path.join(tmpdir.name, 'bgp.pcap')
        with open(name, 'wb') as file:
            file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for index, payload in enumerate((update(), notification(6))):
                tcp = segment(payload)
                header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), index, 0, 64, 6, 0,
                                     bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
                frame = bytes(12) + b'\x08\x00' + header + tcp
                file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)
        for context, chains in ((None, ('TCP:Raw', 'TCP:BGP-4')), (BGPContext(version=2), ('TCP:BGP-2',) * 2),
                                ({'BGP': BGPContext(version=3)}, ('TCP:BGP-3',) * 2)):
            with self.subTest(context=context), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extraction = pcapkit.extract(fin=name, store=True, engine='default', verbose=False, context=context)
                self.addCleanup(close_extractor, extraction)
                self.assertEqual(tuple(str(frame.protochain) for frame in extraction.frame),
                                 tuple(f'Ethernet:IPv4:{chain}' for chain in chains))


class ClassfulProtocolTests(ClassfulTestCase):
    """The members' own names, and the family they join."""

    def test_their_names(self) -> None:
        """Each as Appendix 3 of RFC 1267 names it; BGP-2's ``id()`` the name RFC 1163 gives it."""
        from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.protocols.application.bgp.protocol import BGP

        for version, name, ids in ((2, 'Border Gateway Protocol', ('BGP',)),
                                   (3, 'Border Gateway Protocol 3', ('BGP-3',))):
            klass = member(version)
            layer = klass(update())
            with self.subTest(version=version):
                self.assertTrue(issubclass(klass, BGP))
                self.assertEqual((layer.name, layer.alias, klass.id(), layer.info_name),
                                 (name, f'BGP-{version}', ids, 'bgp'))
                self.assertEqual((layer.length, layer.type, layer.__length_hint__()), (43, MessageType.UPDATE, 19))
                self.assertEqual((klass.index_member(), klass.__index__()), (AppType_TCP.bgp, 179))
        self.assertEqual(BGP.id(), ('BGP', 'BGP-3', 'BGP-4'))


if __name__ == '__main__':
    unittest.main()
