# -*- coding: utf-8 -*-
"""BGP-2 and BGP-3 over TCP port 179 (#3749).

A ``BGPv2`` layer reads as one message, its header and an OPEN, an UPDATE and a
NOTIFICATION by their fields, the octets past the header of another Type kept raw,
each further message in its TCP segment as a further layer, and rebuilds byte for
byte, from its data model and from the fields it is made of. A ``BGPv3`` layer reads
alike, but for its OPEN, which adds a BGP Identifier (RFC 1267, Appendix 2), so the
cases but an OPEN's run on both. Under ``PCAPKIT_MIMIC`` their header and the check
of a BGP Identifier follow the engines, which read them as BGP-4's. Their base gives
an OPEN the member of its Version, and another message the member a ``BGPContext``
names; through TCP, port 179 is bound to a member here where a message is cut before
an OPEN's Version. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import ipaddress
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
OPEN4 = msg(1, struct.pack('!BHHIB', 4, 65001, 180, 0x0A000001, 0))


def update(attrs: bytes = BASE, networks: bytes = NETWORK) -> bytes:
    """An UPDATE, which no BGP-4 parser reads (RFC 1163 and RFC 1267, section 4.3)."""
    return msg(2, struct.pack('!H', len(attrs)) + attrs + networks)


def extra(*attrs: bytes) -> bytes:
    """An UPDATE of the mandatory attributes, then ``attrs``."""
    return update(BASE + b''.join(attrs))


def network(*octets: int) -> bytes:
    """An UPDATE of the mandatory attributes, of the one network ``octets``."""
    return update(networks=bytes(octets))


#: The UPDATE :func:`update` builds by default.
UPDATE = update()
NOTIFICATION = msg(3, bytes((6, 0)))
MIMICS = (None, 'wireshark', 'dpkt', 'scapy')
ZERO_MARKER = 'invalid marker: ' + '00' * 16


def notification(code: int, subcode: int = 0, data: bytes = b'') -> bytes:
    """A NOTIFICATION (RFC 1163 section 4.5)."""
    return msg(3, bytes((code, subcode)) + data)


class Refused(str):
    """The outcome of a parse refused, by its message, which it raises alone, as a protocol holding its warnings
    drops them on a refusal (#3945)."""


def past(field: str) -> 'Refused':
    """A parse refused, as ``field`` runs past the message."""
    return Refused(f'invalid format: {field} runs past the end of the buffer')


def outcomes(unset: 'Outcome', *, wireshark: 'Optional[Outcome]' = None,
             scapy: 'Optional[Outcome]' = None) -> 'dict[Optional[str], Outcome]':
    """The outcome under each value of ``PCAPKIT_MIMIC``: DPKT's as unset, another's as unset if not given."""
    return {None: unset, 'wireshark': unset if wireshark is None else wireshark, 'dpkt': unset,
            'scapy': unset if scapy is None else scapy}


#: The warning of an UPDATE Wireshark flags, as it reads it as BGP-4's, the path attributes as withdrawn routes (#4214).
FLAGGED = "[Type 2] flagged, as Wireshark reads the UPDATE as BGP-4's"
#: The refusal of one it reads past the message so.
PAST = "[Type 2] read past the message, as Wireshark reads the UPDATE as BGP-4's"


def flagged(unset: tuple[str, ...], *, wireshark: 'Optional[tuple[str, ...]]' = None,
            scapy: 'Optional[Outcome]' = None) -> 'dict[Optional[str], Outcome]':
    """The outcomes of an UPDATE Wireshark flags, as :func:`outcomes` gives them, but
    :data:`FLAGGED` under ``wireshark``, after the warnings of the attributes and before those of the networks."""
    read = unset if wireshark is None else wireshark
    at = next((index for index, message in enumerate(read) if 'network' in message), len(read))
    return outcomes(unset, wireshark=(*read[:at], FLAGGED, *read[at:]), scapy=scapy)


def loose(*codes: int) -> tuple[str, ...]:
    """The warnings of the mandatory attributes ``codes`` missing."""
    return tuple(f'[Type 2] missing well-known attribute {code}' for code in codes)


#: The warning of a Type 5 message, which BGP-2 and BGP-3 do not assign.
TYPE_5 = ('invalid message type: 5',)

#: Each message both members read alike, and its outcome under each value of
#: ``PCAPKIT_MIMIC``: the warnings of its parse, or its parse :class:`Refused`, alone
#: (RFC 1163 and RFC 1267, sections 4.1, 4.3 to 4.5, 5 and 6.1 to 6.4).
CASES = (
    ('keepalive', KEEPALIVE, outcomes(())),
    # Wireshark and Scapy find no message there; the RFCs require an OPEN's alone to be all ones.
    ('keepalive of a marker not all ones', msg(4, marker=ZEROS),
     outcomes((), wireshark=Refused(ZERO_MARKER), scapy=Refused(ZERO_MARKER))),
    # Wireshark flags the Length of a KEEPALIVE, an OPEN and a Type 6 message alone; Scapy none.
    ('keepalive of 20', msg(4, b'\x00'), outcomes(('[Type 4] invalid length: 20',), scapy=())),
    ('type 6 of 4099', msg(6, bytes(4080)),
     outcomes(('invalid message type: 6', '[Type 6] invalid length: 4099'), scapy=())),
    ('update of 4099', update(networks=NETWORK * 1015),
     flagged(('[Type 2] invalid length: 4099',), wireshark=(), scapy=())),
    ('update of 35', update(ORIGIN + attr(0x40, 2, b'') + NEXT_HOP, b''),
     flagged(('[Type 2] invalid length: 35',), wireshark=(), scapy=())),
    # Wireshark and Scapy read an UPDATE by BGP-4's fixed fields, and throw short of its Total Path
    # Attribute Length, below 23 octets.
    ('update of 21', msg(2, bytes(2)),
     outcomes(('[Type 2] invalid length: 21', *loose(1, 2, 3)), wireshark=Refused('[Type 2] invalid length: 21'),
              scapy=Refused('[Type 2] invalid length: 21'))),
    ('update of 22', msg(2, bytes(3)),
     outcomes(('[Type 2] invalid length: 22', *loose(1, 2, 3), '[Type 2] 1 octet(s) of networks, not four each'),
              wireshark=Refused('[Type 2] invalid length: 22'), scapy=Refused('[Type 2] invalid length: 22'))),
    ('update of 23', msg(2, bytes(4)),
     outcomes(('[Type 2] invalid length: 23', *loose(1, 2, 3), '[Type 2] 2 octet(s) of networks, not four each'),
              wireshark=(*loose(1, 2, 3), '[Type 2] 2 octet(s) of networks, not four each'),
              scapy=(*loose(1, 2, 3), '[Type 2] 2 octet(s) of networks, not four each'))),
    # Its attributes take 15 octets, which the mandatory ones fill only by breaking a rule.
    ('update of 36', update(attr(0x50, 1, b'\x00') + attr(0x40, 2, b'') + NEXT_HOP, b''),
     flagged(('[Type 2] invalid length: 36', '[Attribute 1] Extended Length for 1 octet(s)'),
              wireshark=('[Attribute 1] Extended Length for 1 octet(s)',),
              scapy=('[Attribute 1] Extended Length for 1 octet(s)',))),
    # Neither flags a Type, but Wireshark reads Types 5, 6 and 128, and Scapy Type 5, as BGP-4's.
    ('type 0', msg(0), outcomes(('invalid message type: 0',), wireshark=(), scapy=())),
    ('type 5', msg(5, bytes.fromhex('00010001')), outcomes(('invalid message type: 5',), wireshark=(), scapy=())),
    ('type 5 of 19', msg(5), outcomes(TYPE_5, wireshark=Refused(*TYPE_5), scapy=())),
    ('type 5 of 22', msg(5, bytes.fromhex('000100')), outcomes(TYPE_5, wireshark=Refused(*TYPE_5),
                                                                scapy=Refused(*TYPE_5))),
    ('type 5 of an orf cut', msg(5, bytes.fromhex('0001000100')),
     outcomes(TYPE_5, wireshark=Refused(*TYPE_5), scapy=Refused(*TYPE_5))),
    ('type 5 of an orf', msg(5, bytes.fromhex('0001000101400000')), outcomes(TYPE_5, wireshark=(), scapy=())),
    ('type 128 of 22', msg(128, bytes.fromhex('000100')),
     outcomes(('invalid message type: 128',), wireshark=Refused('invalid message type: 128'), scapy=())),
    ('type 128 of 23', msg(128, bytes.fromhex('00010001')),
     outcomes(('invalid message type: 128',), wireshark=(), scapy=())),
    ('type 6 of a capability cut', msg(6, b'\x00'),
     outcomes(('invalid message type: 6',), wireshark=Refused('invalid message type: 6'), scapy=())),
    ('type 6 of a capability', msg(6, bytes.fromhex('020000')),
     outcomes(('invalid message type: 6',), wireshark=(), scapy=())),
    ('type 6 of a flagged capability', msg(6, bytes.fromhex('4002000001')),
     outcomes(('invalid message type: 6',), scapy=())),
    # No layout is known past these.
    ('header cut', KEEPALIVE[:18], outcomes(Refused('invalid format: 18 octet(s) for the header'))),
    ('length below 19', msg(4, length=18) + b'\x00', outcomes(Refused('invalid length: 18'))),
    ('length past the octets', msg(4, length=40), outcomes(Refused('length 40 past the 19 octet(s) on the wire'))),
    ('update short of its fixed fields', short(UPDATE, 2)[-1], outcomes(Refused('[Type 2] invalid length: 20'))),
    # Unset and DPKT warn of these Lengths below 37 first, which the refused parse drops (#3945).
    ('attributes past the message', msg(2, b'\x00\x10' + ORIGIN), outcomes(past('[Type 2] path attributes'))),
    ('attribute cut', msg(2, b'\x00\x01\x40'),
     outcomes(past('[Type 2] attribute at octet 0'), wireshark=Refused('[Type 2] invalid length: 22'),
              scapy=Refused('[Type 2] invalid length: 22'))),
    ('attribute length cut', msg(2, b'\x00\x03\x50\x01\x00'), outcomes(past('[Attribute 1] Attribute Length'))),
    ('attribute value past', msg(2, b'\x00\x04\x40\x01\x05\x00'), outcomes(past('[Attribute 1] value'))),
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
    # An UPDATE by its fields and path attributes, whose checks no engine makes, as they read it as
    # BGP-4's (RFC 1163 sections 4.3, 5 and 6.3). Wireshark flags the path attributes it reads as
    # withdrawn routes, as a prefix length over 32, and throws on a Total Path Attribute Length it reads
    # from the networks past the message (#4214).
    ('update', UPDATE, flagged(())),
    ('update of no networks', update(networks=b''), flagged(())),
    ('networks of class A and B', update(networks=bytes((10, 0, 0, 0, 172, 16, 0, 0))), flagged(())),
    ('a subnet', network(172, 16, 1, 0), flagged(('[Type 2] network is no network number: 172.16.1.0',))),
    ('a host', network(192, 0, 2, 1), flagged(('[Type 2] network is no network number: 192.0.2.1',))),
    ('network 0', network(0, 0, 0, 0), flagged(('[Type 2] network is no network number: 0.0.0.0',))),
    ('network 127', network(127, 0, 0, 0), flagged(('[Type 2] network is no network number: 127.0.0.0',))),
    ('a network of class D', network(224, 0, 0, 0),
     flagged(('[Type 2] network is no network number: 224.0.0.0',))),
    ('networks of no whole number', update(networks=NETWORK[:3]),
     flagged(('[Type 2] 3 octet(s) of networks, not four each',))),
    ('networks of one octet', update(networks=NETWORK[:1]),
     flagged(('[Type 2] 1 octet(s) of networks, not four each',))),
    ('origin egp', update(attr(0x40, 1, b'\x01') + AS_PATH + NEXT_HOP), flagged(())),
    ('origin 3', update(attr(0x40, 1, b'\x03') + AS_PATH + NEXT_HOP), flagged(('[Attribute 1] invalid ORIGIN: 3',))),
    ('origin of 2 octets', update(attr(0x40, 1, bytes(2)) + AS_PATH + NEXT_HOP),
     flagged(('[Attribute 1] invalid length: 2',))),
    ('as path empty', update(ORIGIN + attr(0x40, 2, b'') + NEXT_HOP), flagged(())),
    ('as path of 3 octets', update(ORIGIN + attr(0x40, 2, bytes(3)) + NEXT_HOP),
     flagged(('[Attribute 2] invalid length: 3',))),
    ('as routing loop', update(ORIGIN + attr(0x40, 2, struct.pack('!HHH', 1, 2, 1)) + NEXT_HOP),
     flagged(('[Attribute 2] AS routing loop: (1, 2, 1)',))),
    ('next hop of 3 octets', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes(3))),
     flagged(('[Attribute 3] invalid length: 3',))),
    ('next hop of host 0', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes((10, 0, 0, 0)))),
     flagged(('[Attribute 3] NEXT_HOP is no host address: 10.0.0.0',))),
    ('next hop broadcast', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes((192, 0, 2, 255)))),
     flagged(('[Attribute 3] NEXT_HOP is no host address: 192.0.2.255',))),
    ('unreachable', extra(attr(0x40, 4, b'')), flagged(())),
    ('unreachable of a value', extra(attr(0x40, 4, b'\x00')), flagged(('[Attribute 4] invalid length: 1',))),
    ('inter-as metric', extra(attr(0x80, 5, b'\x00\x0a')), flagged(())),
    ('inter-as metric of 3 octets', extra(attr(0x80, 5, bytes(3))), flagged(('[Attribute 5] invalid length: 3',))),
    ('inter-as metric transitive', extra(attr(0xC0, 5, b'\x00\x0a')),
     flagged(('[Attribute 5] invalid flags: 0xc0',))),
    ('origin optional', update(attr(0xC0, 1, b'\x00') + AS_PATH + NEXT_HOP),
     flagged(('[Attribute 1] invalid flags: 0xc0',))),
    ('origin not transitive', update(attr(0x00, 1, b'\x00') + AS_PATH + NEXT_HOP),
     flagged(('[Attribute 1] invalid flags: 0x00',))),
    ('origin partial', update(attr(0x60, 1, b'\x00') + AS_PATH + NEXT_HOP),
     flagged(('[Attribute 1] invalid flags: 0x60',))),
    ('unused flags', update(attr(0x41, 1, b'\x00') + AS_PATH + NEXT_HOP),
     flagged(('[Attribute 1] unused flags set: 0x1',))),
    ('extended length of 1', update(attr(0x50, 1, b'\x00') + AS_PATH + NEXT_HOP),
     flagged(('[Attribute 1] Extended Length for 1 octet(s)',))),
    ('unrecognized optional', extra(attr(0x80, 6, b'ab'), attr(0xC0, 7, b'ab'), attr(0xE0, 8, b'ab')), flagged(())),
    ('unrecognized of 256 octets', extra(attr(0xD0, 6, bytes(256))), flagged(())),
    ('extended length of 255', extra(attr(0xD0, 6, bytes(255))),
     flagged(('[Attribute 6] Extended Length for 255 octet(s)',))),
    ('unrecognized well-known', extra(attr(0x40, 6, b'ab')),
     flagged(('[Attribute 6] unrecognized well-known attribute',))),
    ('unrecognized partial', extra(attr(0xA0, 6, b'ab')), flagged(('[Attribute 6] invalid flags: 0xa0',))),
    ('an attribute twice', update(BASE + ORIGIN), flagged(('[Type 2] attribute 1 more than once',))),
    ('next hop missing', update(ORIGIN + AS_PATH, NETWORK * 2), flagged(loose(3))),
    ('no attributes', update(b'', NETWORK * 4), outcomes(loose(1, 2, 3), wireshark=Refused(PAST))),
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
        # An OPEN by its fields, whose checks no engine makes either, as each reads it by BGP-4's
        # fixed fields, and throws short of them, below 29 octets.
        ('open', open2(), outcomes((), wireshark=Refused('[Type 1] invalid length: 25'),
                                   scapy=Refused('[Type 1] invalid length: 25'))),
        ('open of 28', open2(code=1, auth=b'abc'),
         outcomes(('[Type 1] unsupported Authentication Code: 1',), wireshark=Refused('[Type 1] invalid length: 28'),
                  scapy=Refused('[Type 1] invalid length: 28'))),
        ('open of an authentication code', open2(code=1, auth=b'abcd'),
         outcomes(('[Type 1] unsupported Authentication Code: 1',))),
        ('open of authentication data', open2(auth=b'abcd'),
         outcomes(('[Type 1] 4 octet(s) of Authentication Data, with no Authentication Code',))),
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

#: The warnings a construction makes rather than refuses (#3359): an Authentication
#: Code, whose mechanism lies outside the RFCs (RFC 1163 and RFC 1267, section 4.2),
#: and :data:`FLAGGED`, of an UPDATE the RFCs allow (#4214).
ANOMALOUS = re.compile(r'unsupported Authentication Code: \d+$|' + re.escape(FLAGGED) + '$')

#: The fields of the OPEN :func:`open2` builds.
OPEN = {'my_as': 65001, 'hold_time': 180}
#: The fields of the OPEN :func:`open3` builds.
OPEN3 = {**OPEN, 'bgp_identifier': 0x0A000001}
#: The fields of the mandatory attributes, as :data:`BASE` holds them.
MANDATORY = [{'type': 1, 'value': {'origin': 0}}, {'type': 2, 'value': {'asns': [65001, 65002]}},
             {'type': 3, 'value': {'address': '10.0.0.1'}}]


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
            with collect_protocol_warnings() as parsed, self.assertRaises(ProtocolError) as caught:
                klass(raw)
            self.assertEqual((str(caught.exception), tuple(parsed)), (f'{alias}: {expected}', ()))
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

    def test_an_engine_refuses_to_build_one_short_of_bgp_4(self) -> None:
        """A message Wireshark and Scapy read past, by BGP-4's fixed fields, rebuilds with a warning under
        each, and is refused on construction, as an engine's refusal is where the RFCs read on (#3296)."""
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (msg(2, bytes(2)), msg(2, bytes(3)), *((open2(),) if self.version == 2 else ())):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                layer = self.member(raw)
                fields = self.member._make_data(layer.info)  # pylint: disable=protected-access
            message = f'BGP-{self.version}: [Type {raw[18]}] invalid length: {len(raw)}'
            for value in ('wireshark', 'scapy'):
                with self.subTest(type=raw[18], length=len(raw), mimic=value), mimic(value):
                    with collect_protocol_warnings() as rebuilt:
                        octets = self.member.from_data(layer.info).data
                    self.assertEqual((octets, message in rebuilt), (raw, True))
                    with warnings.catch_warnings(), self.assertRaises(ProtocolError) as caught:
                        warnings.simplefilter('ignore')
                        self.member.from_fields(**fields)
                    self.assertEqual(str(caught.exception), message)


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

    def test_an_update(self) -> None:
        """Its path attributes by their Type Codes, and its Networks as addresses, on both members."""
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.const.bgpv2.path_attribute import PathAttribute
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        raw = update(BASE + attr(0x40, 4, b'') + attr(0x80, 5, b'\x00\x0a') + attr(0xD0, 6, bytes(256)),
                     NETWORK + bytes((10, 0, 0, 0)))
        for klass in (BGPv2, BGPv3):
            with self.subTest(member=klass.__name__):
                message = klass(raw).info.message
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

    def test_what_breaks_its_format_keeps_its_octets(self) -> None:
        """Networks of no whole number of addresses, and a value of a length its Type Code does not take."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(BGPv2(update(networks=NETWORK[:3])).info.message.networks, NETWORK[:3])
            for value in (attr(0x40, 1, bytes(2)), attr(0x40, 2, bytes(3))):
                with self.subTest(value=value.hex()):
                    self.assertEqual(BGPv2(update(value + NEXT_HOP)).info.message.path_attributes[0].value,
                                     value[3:])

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
            for raw in (opener, update(), notification(6)):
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

    def test_an_update_below_37_octets(self) -> None:
        """Warns, cut or whole, as its Length is in the header the capture holds; no engine checks it, but
        Wireshark flags a whole one's path attributes (#4214)."""
        raw, alias = update(ORIGIN + attr(0x40, 2, b'') + NEXT_HOP, b''), f'BGP-{self.version}'
        for keep, value in ((keep, value) for keep in range(len(raw) - 18) for value in MIMICS):
            with self.subTest(keep=keep, mimic=value), mimic(value):
                ipv4, parsed = self.parse(raw, keep)
                warned = [] if value in ('wireshark', 'scapy') else [f'{alias}: [Type 2] invalid length: 35']
                if value == 'wireshark' and keep == len(raw) - 19:
                    # NOTE: Whole, as Wireshark flags the path attributes it reads as withdrawn routes (#4214).
                    warned = [f'{alias}: {FLAGGED}']
                self.assertEqual((str(ipv4.protochain), parsed), (f'IPv4:TCP:{alias}', warned))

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
        """A KEEPALIVE, an OPEN of Version 2 and a NOTIFICATION of Cease, but no UPDATE, below 37 octets."""
        self.assertMakes(KEEPALIVE)
        self.assertMakes(msg(1, bytes((2, 0, 0, 0, 0, 0))), type=1)
        self.assertMakes(notification(6), type=3)
        self.assertRefuses('[Type 2] invalid length: 21', type=2)

    def test_messages(self) -> None:
        self.assertMakes(open2(), type=1, message=OPEN)
        self.assertMakes(open2(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',),
                         type=1, message={**OPEN, 'authentication_code': 1, 'authentication_data': b'ab'})
        self.assertMakes(open2(), type=1, message=open2()[19:])
        self.assertMakes(ZEROS + UPDATE[16:], marker=ZEROS, type=2, message=bytearray(UPDATE[19:]))
        for networks in (['192.0.2.0'], [ipaddress.IPv4Address('192.0.2.0')], NETWORK):
            self.assertMakes(update(), type=2, message={'path_attributes': MANDATORY, 'networks': networks})
        self.assertMakes(extra(attr(0x40, 4, b''), attr(0x80, 5, b'\x00\x0a'), attr(0xC0, 6, b'ab'),
                               attr(0xD0, 7, bytes(256)), attr(0xC0, 8, bytes(255))), type=2,
                         message={'path_attributes': [*MANDATORY, {'type': 4, 'value': b''},
                                                      {'type': 5, 'value': {'value': 10}},
                                                      {'type': 6, 'value': b'ab'}, {'type': 7, 'value': bytes(256)},
                                                      {'type': 8, 'value': bytes(255)}],
                                  'networks': ['192.0.2.0'], 'total_path_attribute_length': 549})
        self.assertMakes(notification(3, 7, b'x'), type=3, message={'code': 3, 'subcode': 7, 'data': b'x'})
        self.assertMakes(KEEPALIVE + KEEPALIVE, total_length=19, payload=KEEPALIVE)

    def test_a_data_model_makes_its_message(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for raw in (open2(), update(), notification(2, 3)):
            info = BGPv2(raw).info
            self.assertMakes(raw, type=info.type, message=info.message)

    def test_a_key_its_builder_never_reads_is_refused(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for fields, message in (
            ({'type': 1, 'message': {'hold': 1}}, "[Type 1] unexpected keyword(s): 'hold' (did you mean 'hold_time'?)"),
            ({'type': 1, 'message': {'bgp_identifier': 1}}, "[Type 1] unexpected keyword(s): 'bgp_identifier'"),
            ({'type': 4, 'message': {'x': 1}}, "[Type 4] unexpected keyword(s): 'x'"),
            ({'type': 2, 'message': {'nlri': []}}, "[Type 2] unexpected keyword(s): 'nlri'"),
            ({'type': 2, 'message': {'path_attributes': [{**MANDATORY[0], 'x': 1}]}},
             "[Attribute 1] unexpected keyword(s): 'x'"),
            ({'type': 2, 'message': {'path_attributes': [{'type': 1, 'value': {'origin': 0, 'y': 1}}]}},
             "[Attribute 1] unexpected keyword(s): 'y'"),
            ({'type': 3, 'message': {'error': 1}}, "[Type 3] unexpected keyword(s): 'error'"),
        ):
            with self.subTest(message=message), self.assertRaises(UnexpectedKeyword) as caught:
                BGPv2.from_fields(**fields)
            self.assertEqual(str(caught.exception), f'BGP-2: {message}')


class ClassfulFitTests(ClassfulTestCase):
    """What each member builds alike: a field of a member or an integer, and the fields :meth:`make` refuses."""

    def test_a_member_or_an_integer(self) -> None:
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.const.bgpv2.error_code import ErrorCode
        from pcapkit.const.bgpv2.message_type import MessageType
        from pcapkit.const.bgpv2.path_attribute import PathAttribute

        for kind in (int, lambda value: value):
            attributes = [{'type': kind(PathAttribute.ORIGIN), 'value': {'origin': kind(Origin.INCOMPLETE)}},
                          *MANDATORY[1:]]
            self.assertMakes(update(attr(0x40, 1, b'\x02') + AS_PATH + NEXT_HOP), type=kind(MessageType.UPDATE),
                             message={'path_attributes': attributes, 'networks': ['192.0.2.0']})
            self.assertMakes(notification(4), type=kind(MessageType.NOTIFICATION),
                             message={'code': kind(ErrorCode.Hold_Timer_Expired)})

    def test_what_does_not_fit_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import FieldValueError

        def attributes(*items: 'Any') -> 'dict[str, Any]':
            return {'type': 2, 'message': {'path_attributes': list(items)}}

        opener, own, other = OPENERS[self.version][0], {2: OPEN, 3: OPEN3}[self.version], 5 - self.version
        for message, fields in (
            (f'invalid marker: must be 16 octets, not {MARKER[:15]!r}', {'marker': MARKER[:15]}),
            ("invalid type: 'OPEN'", {'type': 'OPEN'}),
            ('invalid type: 256', {'type': 256}),
            ('length 20 is not the 19 octet(s) of the message', {'total_length': 20}),
            ('invalid length: 65536', {'total_length': 65536}),
            ("[Type 2] invalid message: 'x'", {'type': 2, 'message': 'x'}),
            ('invalid message type: 5', {'type': 5}),
            ('[Type 4] invalid length: 20', {'type': 4, 'message': b'\x00'}),
            (f'[Type 1] {ZERO_MARKER}', {'marker': ZEROS, 'type': 1, 'message': opener()[19:]}),
            ('[Type 1] unsupported version: 4', {'type': 1, 'message': opener(version=4)[19:]}),
            ('invalid [Type 1] version: 256', {'type': 1, 'message': {'version': 256}}),
            ('invalid [Type 1] My Autonomous System: 65536', {'type': 1, 'message': {'my_as': 65536}}),
            ('invalid [Type 1] Hold Time: -1', {'type': 1, 'message': {'hold_time': -1}}),
            ('invalid [Type 1] Hold Time: 65536', {'type': 1, 'message': {'hold_time': 65536}}),
            ('invalid [Type 1] Authentication Code: 256', {'type': 1, 'message': {'authentication_code': 256}}),
            ("[Type 1] Authentication Data invalid: 'x'", {'type': 1, 'message': {'authentication_data': 'x'}}),
            (f'[Type 1] unsupported version: {other}', {'type': 1, 'message': {**own, 'version': other}}),
            ('[Type 1] invalid length: 20', {'type': 1, 'message': bytes((self.version,))}),
            ('[Type 2] invalid length: 20', {'type': 2, 'message': b'\x00'}),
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
        ):
            self.assertRefuses(message, **fields)
        for name, fields in (('[Type 2] network', {'networks': ['192.0.2.300']}),
                             ('[Attribute 3] address', {'path_attributes': [{'type': 3, 'value': {'address': 'x'}}]})):
            pattern = rf'^BGP-{self.version}: {re.escape(name)}: '
            with self.subTest(name=name), self.assertRaisesRegex(FieldValueError, pattern):
                self.member.from_fields(type=2, message=fields)


class BGPv3FitTests(ClassfulFitTests):
    """The fields on BGP-3."""

    version = 3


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
        layer = BGP(update(), context=BGPContext(version=2))
        self.assertEqual((type(layer), BGP.from_data(layer.info).data), (BGPv2, update()))
        with self.assertRaisesRegex(ProtocolError, r'^BGP-4: '):
            BGP(update())

    def test_the_version_keyword_over_both(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGP, BGPContext
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertIs(type(BGP(update(), version=2, context=BGPContext(version=4))), BGPv2)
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
        for version in (0, 5, True, '2', 2.0):
            with self.subTest(context_version=version), self.assertRaises(ProtocolError) as caught:
                BGPContext(version=version)  # type: ignore[arg-type]
            self.assertEqual(str(caught.exception), f'BGP: invalid version: {version!r}')
        self.assertEqual([BGPContext(version=version).version for version in (1, 2, 3)], [1, 2, 3])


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
        tcp = TCP(segment(update()), context=BGPContext(version=2))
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

        raw = open2() + update() + notification(6) + KEEPALIVE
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
        """Flagged under Wireshark, whose dissect_bgp_pdu flags it, the first message's refused: an OPEN's as
        unset, and another's, which the RFCs allow, warned of and built (#4213)."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        for version, klass in ((2, BGPv2), (3, BGPv3)):
            alias = f'BGP-{version}'
            opened = [f'{alias}: [Type 1] {ZERO_MARKER}']
            # NOTE: A BGP-3 OPEN, as Wireshark throws on BGP-2's, below 29 octets, whatever its Marker.
            for tail, warned in ((msg(4, marker=ZEROS), {'wireshark': [f'{alias}: {ZERO_MARKER}']}),
                                 (open3(marker=ZEROS) if version == 3 else open2(marker=ZEROS, auth=b'abcd'),
                                  dict.fromkeys(MIMICS, opened))):
                raw = KEEPALIVE + tail
                if version == 2 and tail[18] == 1:
                    warned = {value: [*warned[value], f'{alias}: [Type 1] 4 octet(s) of Authentication Data, '
                                      'with no Authentication Code'] for value in MIMICS}
                for value in MIMICS:
                    chain = f'{alias}:Raw' if value == 'scapy' else f'{alias}:{alias}'
                    expected = [] if value == 'scapy' else warned.get(value, [])
                    with self.subTest(version=version, type=tail[18], mimic=value), mimic(value):
                        with collect_protocol_warnings() as parsed:
                            layer = klass(raw)
                        with collect_protocol_warnings() as rebuilt:
                            octets = klass.from_data(layer.info).data
                        self.assertEqual((str(layer.protochain), parsed, octets, rebuilt),
                                         (chain, expected, raw, expected))

    def test_a_short_message_after_a_marker(self) -> None:
        """Refused under Wireshark, which throws past it, as it does past one of a Marker of all ones (#4213)."""
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3

        for version, klass in ((2, BGPv2), (3, BGPv3)):
            alias = f'BGP-{version}'
            tails = [msg(2, bytes(size), marker=ZEROS) for size in (2, 3)]
            for tail in (*tails, *((open2(marker=ZEROS),) if version == 2 else ())):
                for value in MIMICS:
                    with self.subTest(version=version, type=tail[18], length=len(tail), mimic=value), mimic(value):
                        with warnings.catch_warnings():
                            warnings.simplefilter('ignore')
                            layer = klass(KEEPALIVE + tail)
                        error = {'wireshark': f'{alias}: [Type {tail[18]}] invalid length: {len(tail)}',
                                 'scapy': f'{alias}: {"[Type 1] " if tail[18] == 1 else ""}{ZERO_MARKER}'}.get(value)
                        self.assertEqual((str(layer.protochain), layer.payload.info.get('error')),
                                         (f'{alias}:Raw' if error else f'{alias}:{alias}', error))

    def test_a_stop_at_the_layer(self) -> None:
        from pcapkit.protocols.application.bgpv2.protocol import BGPv2

        for kwargs in ({'layer': 'Application'}, {'protocol': 'BGP'}, {'protocol': BGPv2}):
            with self.subTest(**kwargs):
                self.assertEqual(str(BGPv2(update() + KEEPALIVE, **kwargs).protochain), 'BGP-2:Raw')

    def test_an_extraction_takes_the_version(self) -> None:
        """Of the messages but an OPEN, which are read as BGP-4 without one."""
        import pcapkit
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-bgp-')
        self.addCleanup(tmpdir.cleanup)
        name = os.path.join(tmpdir.name, 'bgp.pcap')
        with open(name, 'wb') as file:
            file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for index, payload in enumerate((update(), KEEPALIVE)):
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
        and an UPDATE of none, below 37 octets."""
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        self.assertMakes(KEEPALIVE)
        self.assertMakes(notification(6), type=3)
        self.assertMakes(notification(2, 5, b'x'), type=3, message={'code': 2, 'subcode': 5, 'data': b'x'})
        self.assertMakes(UPDATE, type=2, message=UPDATE[19:])
        self.assertMakes(update(), type=2, message={'path_attributes': MANDATORY, 'networks': ['192.0.2.0']})
        self.assertMakes(open3(), type=1, message=OPEN3)
        self.assertMakes(open3(code=1, auth=b'ab'), ('[Type 1] unsupported Authentication Code: 1',),
                         type=1, message={**OPEN3, 'authentication_code': 1, 'authentication_data': b'ab'})
        self.assertMakes(open3(), type=1, message=open3()[19:])
        self.assertMakes(KEEPALIVE + KEEPALIVE, total_length=19, payload=KEEPALIVE)
        for raw in (open3(), notification(2, 3)):
            info = BGPv3(raw).info
            self.assertMakes(raw, type=info.type, message=info.message)
        self.assertRefuses('[Type 1] BGP Identifier is no host address: 0.0.0.0', type=1)
        self.assertRefuses('[Type 2] invalid length: 21', type=2)
        self.assertRefuses('[Type 1] unsupported version: 2', type=1, message=open3(version=2)[19:])
        for message, fields in (("invalid [Type 1] BGP Identifier: '10.0.0.1'", {'bgp_identifier': '10.0.0.1'}),
                                ('invalid [Type 1] BGP Identifier: 4294967296', {'bgp_identifier': 2 ** 32})):
            self.assertRefuses(message, type=1, message=fields)
        with self.assertRaises(UnexpectedKeyword) as caught:
            BGPv3.from_fields(type=1, message={'identifier': 1})
        self.assertEqual(str(caught.exception),
                         "BGP-3: [Type 1] unexpected keyword(s): 'identifier' (did you mean 'bgp_identifier'?)")

    def test_in_a_segment(self) -> None:
        """At TCP port 179 (RFC 1267 section 2), each message after the first a further layer."""
        from pcapkit.protocols.application.bgpv3.protocol import BGPv3
        from pcapkit.protocols.transport.tcp.protocol import TCP

        raw = open3() + update() + notification(6) + KEEPALIVE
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
