# -*- coding: utf-8 -*-
"""BGP-4 over TCP port 179 (#2981).

A ``BGPv4`` layer reads as one message, its header and the message its Type gives,
and rebuilds byte for byte, from its data model and from the fields it is made of.
Further messages in a segment chain as further layers (#2536); what opens no
whole message stays raw. A ``BGPContext`` gives the session state the octets do
not carry. Every octet string is built here.

"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import (HAS_SCAPY, assert_no_logs, close_extractor, collect_protocol_warnings, mimic,
                            skip_unless_pinned)

if TYPE_CHECKING:
    from typing import Any, Optional, Union

    Outcome = Union[tuple[str, ...], 'Refused']

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

MARKER = b'\xff' * 16


def msg(type_: int, body: bytes = b'', *, marker: bytes = MARKER, length: 'Optional[int]' = None) -> bytes:
    """A message of ``type_`` carrying ``body`` (RFC 4271 section 4.1)."""
    return marker + struct.pack('!HB', 19 + len(body) if length is None else length, type_) + body


def cap(code: int, value: bytes = b'') -> bytes:
    """A capability (RFC 5492 section 4)."""
    return bytes((code, len(value))) + value


def param(type_: int, value: bytes = b'') -> bytes:
    """An Optional Parameter (RFC 4271 section 4.2)."""
    return bytes((type_, len(value))) + value


def caps(*items: bytes) -> bytes:
    """A Capabilities parameter of ``items``."""
    return param(2, b''.join(items))


def open_(params: bytes = b'', *, my_as: int = 65001, hold: int = 180, ident: int = 0x0A000001,
          tail: bytes = b'') -> bytes:
    """An OPEN of ``params``, then ``tail``."""
    return msg(1, bytes((4,)) + struct.pack('!HHI', my_as, hold, ident) + bytes((len(params),)) + params + tail)


def open_ext(params: bytes = b'') -> bytes:
    """An OPEN of the extended Optional Parameters format (RFC 9072 section 2)."""
    return msg(1, bytes((4,)) + struct.pack('!HHI', 65001, 180, 0x0A000001) + bytes((255, 255))
               + struct.pack('!H', len(params)) + params)


def ext_param(type_: int, value: bytes = b'') -> bytes:
    """An Optional Parameter of the extended format."""
    return bytes((type_,)) + struct.pack('!H', len(value)) + value


def attr(flags: int, code: int, value: bytes) -> bytes:
    """A path attribute (RFC 4271 section 4.3)."""
    if flags & 0x10:
        return bytes((flags, code)) + struct.pack('!H', len(value)) + value
    return bytes((flags, code, len(value))) + value


ORIGIN = attr(0x40, 1, b'\x00')
AS_PATH = attr(0x40, 2, b'\x02\x01\xfd\xe9')
NEXT_HOP = attr(0x40, 3, b'\x0a\x00\x00\x01')
BASE = ORIGIN + AS_PATH + NEXT_HOP
NLRI = bytes((24, 192, 0, 2))
KEEPALIVE = msg(4)
#: An IPv6 global and link-local address.
GL = ipaddress.IPv6Address('2001:db8::1').packed
LL = ipaddress.IPv6Address('fe80::1').packed
#: An AS_PATH both AS number widths lay out.
EITHER = b'\x02\x02\xfd\xe9\xfd\xea\x02\x01\xfd\xeb'


def update(attrs: bytes = BASE, nlri: bytes = NLRI, withdrawn: bytes = b'') -> bytes:
    """An UPDATE (RFC 4271 section 4.3)."""
    return msg(2, struct.pack('!H', len(withdrawn)) + withdrawn + struct.pack('!H', len(attrs)) + attrs + nlri)


def extra(*attrs: bytes) -> bytes:
    """An UPDATE of the well-known attributes, then ``attrs``."""
    return update(BASE + b''.join(attrs))


def path(value: bytes, *attrs: bytes) -> bytes:
    """An UPDATE whose AS_PATH is ``value``, then ``attrs``."""
    return update(ORIGIN + attr(0x40, 2, value) + NEXT_HOP + b''.join(attrs))


def mp(*attrs: bytes) -> bytes:
    """An UPDATE of no NLRI, of ORIGIN, AS_PATH and ``attrs``."""
    return update(ORIGIN + AS_PATH + b''.join(attrs), nlri=b'')


def mp_reach(afi: int = 1, safi: int = 1, next_hop: bytes = b'\x0a\x00\x00\x01', reserved: int = 0,
             nlri: bytes = NLRI) -> bytes:
    """An MP_REACH_NLRI (RFC 4760 section 3)."""
    return attr(0x80, 14, struct.pack('!HBB', afi, safi, len(next_hop)) + next_hop + bytes((reserved,)) + nlri)


def unreach(value: bytes, *attrs: bytes) -> bytes:
    """An UPDATE of no NLRI, of an MP_UNREACH_NLRI of ``value``, then ``attrs``."""
    return update(attr(0x80, 15, value) + b''.join(attrs), nlri=b'')


def rr(rest: bytes, head: bytes = b'\x00\x01\x00\x01') -> bytes:
    """A ROUTE-REFRESH of ``head``, its AFI, subtype and SAFI, then ``rest`` (RFC 7313 section 3.2)."""
    return msg(5, head + rest)


class Refused(str):
    """The outcome of a parse refused, by its message."""


def same(outcome: 'Outcome') -> 'tuple[Outcome, Outcome, Outcome]':
    """An outcome unset, under ``wireshark`` and under ``scapy`` alike."""
    return outcome, outcome, outcome


ZERO = 'invalid marker: ' + '00' * 16
CAP_PAST = '[Type 1] capability past the Capabilities parameter at octet {}'
WIDTHS = '[Attribute 2] invalid AS path: no AS number width lays it out'
AT_TWO = '[Attribute 2] invalid AS path: {} octet(s) at 2-octet AS numbers'
FLAGGED = '[Type 5] {} octet(s) past the SAFI flagged, as Wireshark reads them'
READ_PAST = '[Type 5] {} octet(s) past the SAFI read past the message, as Wireshark reads them'
SCAPY_PAST = '[Type 5] {} octet(s) past the SAFI refused, as Scapy reads them'
TYPE_6 = ('invalid message type: 6',)
TYPE_128 = ('invalid message type: 128',)
DATA = ('[Type 3] Data flagged, as Wireshark reads it',)

#: Each case and its outcome, unset and under ``dpkt``, under ``wireshark`` and
#: under ``scapy``: the warnings of its parse, or its parse :class:`Refused`.
CASES = (
    # The header and the Type.
    ('keepalive', KEEPALIVE, *same(())),
    ('marker not all ones', msg(4, marker=bytes(16)), (ZERO,), Refused(ZERO), Refused(ZERO)),
    ('type 0', msg(0), ('invalid message type: 0',), (), ()),
    ('type 7', msg(7, b'\x00'), ('invalid message type: 7',), (), ()),
    ('type 9', msg(9, b'abc'), ('invalid message type: 9',), (), ()),
    ('keepalive of 20', msg(4, b'\x00'), ('[Type 4] invalid length: 20',), ('[Type 4] invalid length: 20',), ()),
    ('open of 4097', open_(tail=bytes(4068)),
     ('[Type 1] invalid length: 4097', '[Type 1] 4068 octet(s) past the Optional Parameters'),
     ('[Type 1] invalid length: 4097',), ()),
    ('update over 4096', extra(attr(0xd0, 99, bytes(4150))), *same(())),
    ('header cut', KEEPALIVE[:18], *same(Refused('invalid format: 18 octet(s) for the header'))),
    ('length 18', msg(4, length=18), *same(Refused('invalid length: 18'))),
    ('length past the wire', msg(4, length=32), *same(Refused('length 32 past the 19 octet(s) on the wire'))),
    ('open short', msg(1, b'\x04\xfd\xe9'), *same(Refused('[Type 1] invalid length: 22'))),
    ('update short', msg(2, b'\x00'), *same(Refused('[Type 2] invalid length: 20'))),
    ('notification short', msg(3, b'\x06'), *same(Refused('[Type 3] invalid length: 20'))),
    ('route refresh short', msg(5, b'\x00\x01\x00'), *same(Refused('[Type 5] invalid length: 22'))),
    # Types 6 and 128, which Wireshark reads.
    ('type 6', msg(6), TYPE_6, (), ()),
    ('type 6, a capability', msg(6, b'\x02\x00\x00'), TYPE_6, (), ()),
    ('type 6, cut', msg(6, b'\x02\x00'), TYPE_6, Refused(TYPE_6[0]), ()),
    ('type 6, multiprotocol of 3', msg(6, b'\x01\x03\x00\x00\x01\x00'), TYPE_6, TYPE_6, ()),
    ('type 6, graceful restart helper', msg(6, b'\x40\x02\x00\x00\xb4'), TYPE_6, TYPE_6, ()),
    ('type 6 over 4096', msg(6, b'\x02\x00\x00' * 1394), TYPE_6, TYPE_6, ()),
    ('type 128, cut', msg(128, b'\x00\x01'), TYPE_128, Refused(TYPE_128[0]), ()),
    ('type 128', msg(128, b'\x00\x01\x00\x01'), TYPE_128, (), ()),
    ('type 128, two octets', msg(128, b'\x00\x01\x00\x01\x00\x00'), TYPE_128, Refused(TYPE_128[0]), ()),
    ('type 128, a CP-ORF', msg(128, b'\x00\x01\x00\x01\x01\x41\x00\x00'), TYPE_128, TYPE_128, ()),
    # OPEN.
    ('open', open_(caps(cap(1, b'\x00\x01\x00\x01'), cap(2), cap(65, struct.pack('!I', 65001)))), *same(())),
    ('version 3', msg(1, b'\x03\xfd\xe9\x00\xb4\x0a\x00\x00\x01\x00'),
     *same(Refused('[Type 1] unsupported version: 3'))),
    ('optional parameters past', msg(1, b'\x04\xfd\xe9\x00\xb4\x0a\x00\x00\x01\x09\x02\x00'),
     *same(Refused('[Type 1] Optional Parameters of 9 octet(s) past the message'))),
    ('parameter past', open_(b'\x02\x05\x02\x00'),
     *same(Refused('[Type 1] [Parameter 2] length 5 past the Optional Parameters'))),
    ('parameter cut', open_(b'\x02'), *same(Refused('[Type 1] Optional Parameter cut at octet 0'))),
    ('my_as 0', open_(my_as=0), ('[Type 1] invalid My Autonomous System: 0',), (), ()),
    ('hold time 1', open_(hold=1), ('[Type 1] invalid Hold Time: 1',), (), ()),
    ('hold time 2', open_(hold=2), ('[Type 1] invalid Hold Time: 2',), (), ()),
    ('identifier 0', open_(ident=0), ('[Type 1] invalid BGP Identifier: 0',), (), ()),
    ('octets past the parameters', open_(caps(cap(2)), tail=b'\x00\x00'),
     ('[Type 1] 2 octet(s) past the Optional Parameters',), (), ()),
    ('authentication', open_(param(1, b'\x01abc')), ('[Type 1] deprecated parameter: 1',), (), ()),
    ('parameter 3', open_(param(3, b'abc')), ('[Type 1] unsupported parameter: 3',),
     ('[Type 1] unsupported parameter: 3',), ()),
    ('parameter 3, empty', open_(param(3)), ('[Type 1] unsupported parameter: 3',), (), ()),
    ('empty capabilities', open_(param(2)), ('[Type 1] empty Capabilities parameter',), (), ()),
    # A capability past its parameter.
    ('capability past', open_(param(2, b'\x02\x02') + param(2, b'\x02\x00')), *same((CAP_PAST.format(0),))[:2], ()),
    ('capability past the message', open_(param(2, b'\x41\x04\x00')),
     (CAP_PAST.format(0),), Refused(CAP_PAST.format(0)), Refused(CAP_PAST.format(0))),
    ('capability cut', open_(param(2, b'\x02')),
     (CAP_PAST.format(0),), Refused(CAP_PAST.format(0)), Refused(CAP_PAST.format(0))),
    ('second capability cut', open_(param(2, b'\x02\x00\x02')),
     (CAP_PAST.format(2),), Refused(CAP_PAST.format(2)), ()),
    ('multiprotocol past', open_(param(2, b'\x01\x04\x00\x01\x00') + param(2, b'\x02\x00')),
     (CAP_PAST.format(0),), (CAP_PAST.format(0),), Refused(CAP_PAST.format(0))),
    ('capability past, after another', open_(caps(cap(64, b'\x00\xb4'), b'\x02')),
     (CAP_PAST.format(4),), Refused(CAP_PAST.format(4)), ()),
    ('graceful restart of 0, second cut', open_(param(2, b'\x40\x00\x2a')),
     (CAP_PAST.format(2),), Refused(CAP_PAST.format(2)), Refused(CAP_PAST.format(2))),
    ('multiprotocol of 0, second cut', open_(param(2, b'\x01\x00\xb7')),
     (CAP_PAST.format(2),), Refused(CAP_PAST.format(2)), Refused(CAP_PAST.format(2))),
    ('4-octet AS of 0, second cut', open_(param(2, b'\x41\x00\x0f')),
     (CAP_PAST.format(2),), Refused(CAP_PAST.format(2)), Refused(CAP_PAST.format(2))),
    ('graceful restart of 0, second past', open_(param(2, b'\x40\x00\x00\xff')),
     (CAP_PAST.format(2),), Refused(CAP_PAST.format(2)), ()),
    ('orf capability past', open_(param(2, b'\x03\x06\x00\x01\x00') + param(2, b'\x02\x00')),
     *same((CAP_PAST.format(0),))[:2], ()),
    # A capability value breaking its format.
    ('multiprotocol of 3', open_(caps(cap(1, b'\x00\x01\x00'))), ('[Capability 1] invalid length: 3 octet(s)',),
     ('[Capability 1] invalid length: 3 octet(s)',), Refused('[Capability 1] invalid length: 3 octet(s)')),
    ('multiprotocol of 3, then more', open_(caps(cap(1, b'\x00\x01\x00'), cap(2))),
     *same(('[Capability 1] invalid length: 3 octet(s)',))[:2], ()),
    ('multiprotocol of 3, after another', open_(caps(cap(2), cap(1, b'\x00\x01\x00'))),
     *same(('[Capability 1] invalid length: 3 octet(s)',))[:2], ()),
    ('multiprotocol of 3, then a parameter', open_(caps(cap(1, b'\x00\x01\x00')) + caps(cap(2))),
     ('[Capability 1] invalid length: 3 octet(s)',), ('[Capability 1] invalid length: 3 octet(s)',),
     Refused('[Capability 1] invalid length: 3 octet(s)')),
    ('multiprotocol of 5', open_(caps(cap(1, b'\x00\x01\x00\x01\x00'))),
     ('[Capability 1] invalid length: 5 octet(s)',), ('[Capability 1] invalid length: 5 octet(s)',), ()),
    ('route refresh of 1', open_(caps(cap(2, b'\x00'))),
     *same(('[Capability 2] invalid length: 1 octet(s)',))[:2], ()),
    ('4-octet AS of 2', open_(caps(cap(65, b'\xfd\xe9'))), ('[Capability 65] invalid length: 2 octet(s)',),
     ('[Capability 65] invalid length: 2 octet(s)',), Refused('[Capability 65] invalid length: 2 octet(s)')),
    ('graceful restart of 0', open_(caps(cap(64))), ('[Capability 64] invalid length: 0 octet(s)',),
     ('[Capability 64] invalid length: 0 octet(s)',), Refused('[Capability 64] invalid length: 0 octet(s)')),
    ('graceful restart of 0, then more', open_(caps(cap(64), cap(2))),
     *same(('[Capability 64] invalid length: 0 octet(s)',))[:2], ()),
    ('graceful restart of 1', open_(caps(cap(64, b'\x00'))), ('[Capability 64] invalid length: 1 octet(s)',),
     ('[Capability 64] invalid length: 1 octet(s)',), Refused('[Capability 64] invalid length: 1 octet(s)')),
    ('graceful restart of 3', open_(caps(cap(64, b'\x00\xb4\x00'))),
     ('[Capability 64] invalid length: 3 octet(s)',), ('[Capability 64] invalid length: 3 octet(s)',), ()),
    ('graceful restart of 7', open_(caps(cap(64, b'\x00\xb4\x00\x01\x01\x80\x00'))),
     ('[Capability 64] invalid length: 7 octet(s)',), Refused('[Capability 64] invalid length: 7 octet(s)'), ()),
    ('graceful restart of 7, then more', open_(caps(cap(64, b'\x00\xb4\x00\x01\x01\x80\x00'), cap(2), cap(2))),
     *same(('[Capability 64] invalid length: 7 octet(s)',))[:2], ()),
    ('add-path of 5', open_(caps(cap(69, b'\x00\x01\x01\x03\x00'))),
     *same(('[Capability 69] invalid length: 5 octet(s)',))[:2], ()),
    ('4-octet AS 0, then multiprotocol of 3', open_(caps(cap(65, bytes(4))) + caps(cap(1, b'\x00\x01\x00'))),
     ('[Capability 65] invalid AS number: 0', '[Capability 1] invalid length: 3 octet(s)'),
     ('[Capability 1] invalid length: 3 octet(s)',), Refused('[Capability 1] invalid length: 3 octet(s)')),
    # A capability value breaking a rule.
    ('graceful restart of no family', open_(caps(cap(64, b'\x00\xb4'))),
     (), ('[Capability 64] supported in Helper mode only, which Wireshark flags',), ()),
    ('restart flags', open_(caps(cap(64, b'\x30\xb4\x00\x01\x01\x80'))),
     ('[Capability 64] invalid Restart Flags: 0x3',), (), ()),
    ('flags for address family', open_(caps(cap(64, b'\x00\xb4\x00\x01\x01\x81'))),
     ('[Capability 64] invalid flags for address family: 0x81',), (), ()),
    ('send/receive 4', open_(caps(cap(69, b'\x00\x01\x01\x04'))),
     ('[Capability 69] invalid Send/Receive: 4',), (), ()),
    ('4-octet AS 0', open_(caps(cap(65, bytes(4)))), ('[Capability 65] invalid AS number: 0',), (), ()),
    ('4-octet AS 0, second', open_(caps(cap(2), cap(65, bytes(4)))),
     ('[Capability 65] invalid AS number: 0',), (), ()),
    ('4-octet AS 0, own parameter', open_(caps(cap(2)) + caps(cap(65, bytes(4)))),
     ('[Capability 65] invalid AS number: 0',), (), ()),
    # The extended format.
    ('extended open', open_ext(ext_param(2, cap(65, struct.pack('!I', 65001)))), *same(())),
    ('extended open, no parameters', open_ext(), *same(())),
    ('extended, empty capabilities', open_ext(ext_param(2)),
     *same(('[Type 1] empty Capabilities parameter',))[:2], ()),
    ('extended, 4-octet AS 0', open_ext(ext_param(2, cap(65, bytes(4)))),
     *same(('[Capability 65] invalid AS number: 0',))[:2], ()),
    ('extended, graceful restart of no family', open_ext(ext_param(2, cap(64, b'\x00\xb4'))), *same(())),
    ('extended, multiprotocol of 3', open_ext(ext_param(2, cap(1, b'\x00\x01\x00'))),
     *same(('[Capability 1] invalid length: 3 octet(s)',))[:2], ()),
    ('extended, capability past', open_ext(ext_param(2, b'\x02\x02')), *same((CAP_PAST.format(0),))[:2], ()),
    ('extended, authentication', open_ext(ext_param(1, b'\x01abc')),
     *same(('[Type 1] deprecated parameter: 1',))[:2], ()),
    ('extended, parameter 3', open_ext(ext_param(3)), *same(('[Type 1] unsupported parameter: 3',))[:2], ()),
    ('extended length cut', msg(1, b'\x04' + struct.pack('!HHI', 65001, 180, 1) + b'\xff\xff'),
     *same(Refused('[Type 1] Extended Opt. Parm. Length past the message'))),
    ('extended parameter cut', open_ext(b'\x02\x00'), *same(Refused('[Type 1] Optional Parameter cut at octet 0'))),
    # UPDATE.
    ('update', update(), *same(())),
    ('withdrawn routes past', msg(2, b'\x00\x09\x00\x00'),
     *same(Refused('[Type 2] Withdrawn Routes Length 9 past the message'))),
    ('path attributes past', msg(2, b'\x00\x00\x00\x09'),
     *same(Refused('[Type 2] Total Path Attribute Length 9 past the message'))),
    ('attribute past', update(BASE + b'\x40\x01\x05\x00'),
     *same(Refused('[Attribute 1] length 5 past the path attributes'))),
    ('attribute cut', update(BASE + b'\x40'), *same(Refused('[Type 2] path attribute cut at octet 18'))),
    ('unused flag bits', update(attr(0x41, 1, b'\x00') + AS_PATH + NEXT_HOP),
     ('[Attribute 1] invalid attribute flags: 0x41',), (), ()),
    ('partial on well-known', update(attr(0x60, 1, b'\x00') + AS_PATH + NEXT_HOP),
     ('[Attribute 1] invalid attribute flags: 0x60',), (), ()),
    ('optional on well-known', update(attr(0xc0, 1, b'\x00') + AS_PATH + NEXT_HOP),
     ('[Attribute 1] invalid attribute flags: 0xc0',), (), ()),
    ('unknown, optional clear', extra(attr(0x40, 99, b'x')), ('[Attribute 99] invalid attribute flags: 0x40',), (), ()),
    ('duplicate attribute', update(ORIGIN + BASE), ('[Attribute 1] appears more than once',), (), ()),
    ('missing next_hop', update(ORIGIN + AS_PATH), ('[Type 2] missing well-known attribute: 3',), (), ()),
    ('missing for an mp_reach_nlri', update(mp_reach(), nlri=b''),
     ('[Type 2] missing well-known attribute: 1', '[Type 2] missing well-known attribute: 2'), (), ()),
    ('nlri of no attributes', update(b'', nlri=bytes((33,)) + bytes(5)),
     ('[Type 2] NLRI invalid prefix length: 33', '[Type 2] missing well-known attribute: 1',
      '[Type 2] missing well-known attribute: 2', '[Type 2] missing well-known attribute: 3'), (), ()),
    ('med of 3, then a duplicate', extra(attr(0x80, 4, b'\x00\x00\x01'), ORIGIN),
     ('[Attribute 4] invalid length: 3 octet(s)', '[Attribute 1] appears more than once'),
     ('[Attribute 4] invalid length: 3 octet(s)',), Refused('[Attribute 4] invalid length: 3 octet(s)')),
    ('withdrawn prefix 33', update(withdrawn=bytes((33,)) + bytes(5)),
     *same(('[Type 2] Withdrawn Routes invalid prefix length: 33',))[:2], ()),
    ('withdrawn prefix past', update(withdrawn=bytes((24, 10))),
     *same(('[Type 2] Withdrawn Routes prefix past the octets at octet 0',))[:2], ()),
    ('nlri prefix 33', update(nlri=bytes((33,)) + bytes(5)),
     ('[Type 2] NLRI invalid prefix length: 33',), Refused('[Type 2] NLRI invalid prefix length: 33'), ()),
    ('nlri prefix past', update(nlri=bytes((24, 10))),
     ('[Type 2] NLRI prefix past the octets at octet 0',), Refused('[Type 2] NLRI prefix past the octets at octet 0'),
     ()),
    ('nlri trailing bits', update(nlri=bytes((23, 192, 0, 3))), *same(())),
    # A well-known attribute.
    ('origin of 0', update(attr(0x40, 1, b'') + AS_PATH + NEXT_HOP),
     *same(('[Attribute 1] invalid length: 0 octet(s)',))[:2], ()),
    ('origin of 2', update(attr(0x40, 1, b'\x00\x00') + AS_PATH + NEXT_HOP),
     *same(('[Attribute 1] invalid length: 2 octet(s)',))[:2], ()),
    ('origin 3', update(attr(0x40, 1, b'\x03') + AS_PATH + NEXT_HOP), ('[Attribute 1] invalid origin: 3',), (), ()),
    ('as_path AS 0', path(b'\x02\x01\x00\x00'), ('[Attribute 2] invalid AS number: 0',), (), ()),
    ('as_path of 4-octet AS numbers', path(b'\x02\x01\x00\x00\xfd\xe9'), *same(())),
    ('as_path of two 4-octet segments', path(b'\x02\x01\x00\x00\xfd\xe9\x01\x01\x00\x00\xfd\xea'), *same(())),
    ('as_path of either width', path(EITHER), *same(())),
    ('as_path of either width, an aggregator of 6', path(EITHER, attr(0xc0, 7, b'\xfd\xe9\x0a\x00\x00\x01')),
     *same(())),
    ('as_path of either width, an aggregator of 8',
     path(EITHER, attr(0xc0, 7, b'\x00\x00\xfd\xe9\x0a\x00\x00\x01')), *same(())),
    ('as_path empty', path(b''), *same(())),
    ('as_path of neither width', path(b'\x02\x02\xfd'), (WIDTHS,), (WIDTHS,), Refused(AT_TWO.format(3))),
    ('as_path segment type 9', path(b'\x09\x01\xfd\xe9'), (WIDTHS,), (), ()),
    ('as_path segment of no AS', path(b'\x02\x00'), (WIDTHS,), (), ()),
    ('as_path of 1', path(b'\x02'), (WIDTHS,), Refused(WIDTHS), Refused(AT_TWO.format(1))),
    ('as_path segment past', path(b'\x02\x03\xfd\xe9'), *same((WIDTHS,))[:2], ()),
    ('as_path last', update(ORIGIN + NEXT_HOP + AS_PATH, nlri=b''),
     (), Refused('[Attribute 2] read past the message, as Wireshark reads it'), ()),
    ('as_path of a stray octet, last',
     update(ORIGIN + NEXT_HOP + attr(0x40, 2, b'\x02\x01\x00\x00\xfd\xe9\x02'), nlri=b''),
     (WIDTHS,), Refused(WIDTHS), Refused(AT_TWO.format(7))),
    ('next_hop of 0', update(ORIGIN + AS_PATH + attr(0x40, 3, b'')),
     *same(('[Attribute 3] invalid length: 0 octet(s)',))[:2], ()),
    ('next_hop of 3', update(ORIGIN + AS_PATH + attr(0x40, 3, bytes(3))), ('[Attribute 3] invalid length: 3 octet(s)',),
     ('[Attribute 3] invalid length: 3 octet(s)',), Refused('[Attribute 3] invalid length: 3 octet(s)')),
    ('next_hop of 5', update(ORIGIN + AS_PATH + attr(0x40, 3, b'\x0a\x00\x00\x01\x00')),
     *same(('[Attribute 3] invalid length: 5 octet(s)',))[:2], ()),
    ('local_pref of 3', extra(attr(0x40, 5, bytes(3))), ('[Attribute 5] invalid length: 3 octet(s)',),
     ('[Attribute 5] invalid length: 3 octet(s)',), Refused('[Attribute 5] invalid length: 3 octet(s)')),
    ('atomic_aggregate of 1', extra(attr(0x40, 6, b'\x00')),
     *same(('[Attribute 6] invalid length: 1 octet(s)',))[:2], ()),
    # An optional attribute.
    ('med of 3', extra(attr(0x80, 4, b'\x00\x00\x01')), ('[Attribute 4] invalid length: 3 octet(s)',),
     ('[Attribute 4] invalid length: 3 octet(s)',), Refused('[Attribute 4] invalid length: 3 octet(s)')),
    ('aggregator of 3', extra(attr(0xc0, 7, bytes(3))), ('[Attribute 7] invalid length: 3 octet(s)',),
     ('[Attribute 7] invalid length: 3 octet(s)',), Refused('[Attribute 7] invalid length: 3 octet(s)')),
    ('aggregator of 7', extra(attr(0xc0, 7, bytes(7))), *same(('[Attribute 7] invalid length: 7 octet(s)',))[:2], ()),
    ('aggregator of 6 at 4-octet AS numbers',
     path(b'\x02\x01\x00\x00\xfd\xe9', attr(0xc0, 7, b'\xfd\xe9\x0a\x00\x00\x01')),
     ('[Attribute 7] invalid length: 6 octet(s)',), (), ()),
    ('aggregator AS 0', extra(attr(0xc0, 7, b'\x00\x00\x0a\x00\x00\x01')), ('[Attribute 7] invalid AS number: 0',),
     (), ()),
    ('communities of 0', extra(attr(0xc0, 8, b'')), ('[Attribute 8] invalid length: 0 octet(s)',), (), ()),
    ('communities of 3', extra(attr(0xc0, 8, bytes(3))), ('[Attribute 8] invalid length: 3 octet(s)',),
     ('[Attribute 8] invalid length: 3 octet(s)',), Refused('[Attribute 8] invalid length: 3 octet(s)')),
    ('communities of 5', extra(attr(0xc0, 8, bytes(5))), *same(('[Attribute 8] invalid length: 5 octet(s)',))[:2], ()),
    ('communities of an extended length', extra(attr(0xd0, 8, b'\xfd\xe9\x00\x64')), *same(())),
    ('originator_id of 3', extra(attr(0x80, 9, bytes(3))), ('[Attribute 9] invalid length: 3 octet(s)',),
     ('[Attribute 9] invalid length: 3 octet(s)',), Refused('[Attribute 9] invalid length: 3 octet(s)')),
    ('cluster_list of 5', extra(attr(0x80, 10, bytes(5))), ('[Attribute 10] invalid length: 5 octet(s)',),
     ('[Attribute 10] invalid length: 5 octet(s)',), Refused('[Attribute 10] invalid length: 5 octet(s)')),
    ('extended communities of 9', extra(attr(0xc0, 16, bytes(9))), ('[Attribute 16] invalid length: 9 octet(s)',),
     ('[Attribute 16] invalid length: 9 octet(s)',), Refused('[Attribute 16] invalid length: 9 octet(s)')),
    ('extended communities of 10', extra(attr(0xc0, 16, bytes(8) + b'\x00\x02')),
     *same(('[Attribute 16] invalid length: 10 octet(s)',))[:2], ()),
    ('extended communities of 13, type 3', extra(attr(0xc0, 16, bytes(8) + b'\x03\x00' + bytes(3))),
     *same(('[Attribute 16] invalid length: 13 octet(s)',))[:2], ()),
    ('extended communities of 13, type 7', extra(attr(0xc0, 16, bytes(8) + b'\x07\x02' + bytes(3))),
     *same(('[Attribute 16] invalid length: 13 octet(s)',))[:2], ()),
    ('extended communities of 13, type 0', extra(attr(0xc0, 16, bytes(8) + b'\x00\x02' + bytes(3))),
     ('[Attribute 16] invalid length: 13 octet(s)',), ('[Attribute 16] invalid length: 13 octet(s)',),
     Refused('[Attribute 16] invalid length: 13 octet(s)')),
    ('extended communities of 13, type 80/07', extra(attr(0xc0, 16, bytes(8) + b'\x80\x07' + bytes(3))),
     ('[Attribute 16] invalid length: 13 octet(s)',), ('[Attribute 16] invalid length: 13 octet(s)',),
     Refused('[Attribute 16] invalid length: 13 octet(s)')),
    ('extended community 81/01', extra(attr(0xc0, 16, b'\x81\x01' + bytes(6))),
     (), (), Refused('[Attribute 16] refused, as Scapy reads it')),
    ('extended community 82/00', extra(attr(0xc0, 16, b'\x82\x00' + bytes(6))),
     (), (), Refused('[Attribute 16] refused, as Scapy reads it')),
    ('extended community 81/08', extra(attr(0xc0, 16, b'\x81\x08' + bytes(6))), *same(())),
    ('as4_path', extra(attr(0xc0, 17, b'\x02\x01\x00\x00\xfd\xe9')), *same(())),
    ('as4_path of two segments', extra(attr(0xc0, 17, b'\x02\x01\x00\x00\xfd\xe9\x01\x01\x00\x00\xfd\xea')),
     (), (), Refused('[Attribute 17] refused, as Scapy reads it')),
    ('as4_path confederation', extra(attr(0xc0, 17, b'\x03\x01\x00\x00\xfd\xe9')),
     ('[Attribute 17] confederation segment in an AS4_PATH',), (), ()),
    ('as4_path empty', extra(attr(0xc0, 17, b'')), ('[Attribute 17] invalid AS path: empty',), (), ()),
    ('as4_path segment type 9', extra(attr(0xc0, 17, b'\x09\x01\x00\x00\xfd\xe9')),
     ('[Attribute 17] invalid segment type: 9',), (), ()),
    ('as4_path segment of no AS', extra(attr(0xc0, 17, b'\x02\x00')),
     ('[Attribute 17] invalid segment length: 0',), (), ()),
    ('as4_path of 1', extra(attr(0xc0, 17, b'\x02')),
     ('[Attribute 17] invalid AS path: 1 octet(s) at 4-octet AS numbers',),
     Refused('[Attribute 17] invalid AS path: 1 octet(s) at 4-octet AS numbers'),
     Refused('[Attribute 17] invalid AS path: 1 octet(s) at 4-octet AS numbers')),
    ('as4_path of 5', extra(attr(0xc0, 17, b'\x02\x01\x00\x00\xfd')),
     ('[Attribute 17] invalid AS path: 5 octet(s) at 4-octet AS numbers',), (),
     Refused('[Attribute 17] invalid AS path: 5 octet(s) at 4-octet AS numbers')),
    ('as4_path segment past', extra(attr(0xc0, 17, b'\x02\x02\x00\x00\xfd\xe9')),
     ('[Attribute 17] invalid AS path: 6 octet(s) at 4-octet AS numbers',), (), ()),
    ('as4_path at 4-octet AS numbers', path(b'\x02\x01\x00\x00\xfd\xe9', attr(0xc0, 17, b'\x02\x01\x00\x00\xfd\xe9')),
     ('[Attribute 17] carried where AS numbers are of four octets',), (), ()),
    ('as4_aggregator', extra(attr(0xc0, 18, b'\xfa\x56\xea\x00\x0a\x00\x00\x01')), *same(())),
    ('as4_aggregator of 3', extra(attr(0xc0, 18, bytes(3))),
     *same(('[Attribute 18] invalid length: 3 octet(s)',))[:2], ()),
    ('as4_aggregator of 7', extra(attr(0xc0, 18, bytes(7))),
     *same(('[Attribute 18] invalid length: 7 octet(s)',))[:2], ()),
    ('as4_aggregator at 4-octet AS numbers',
     path(b'\x02\x01\x00\x00\xfd\xe9', attr(0xc0, 18, b'\xfa\x56\xea\x00\x0a\x00\x00\x01')),
     ('[Attribute 18] carried where AS numbers are of four octets',), (), ()),
    ('large communities', extra(attr(0xc0, 32, bytes(range(12)))), *same(())),
    ('large communities of 1', extra(attr(0xc0, 32, bytes(1))), ('[Attribute 32] invalid length: 1 octet(s)',), (), ()),
    ('large communities of 13', extra(attr(0xc0, 32, bytes(13))),
     ('[Attribute 32] invalid length: 13 octet(s)',), (), ()),
    ('otc of 3', extra(attr(0xc0, 35, bytes(3))), *same(('[Attribute 35] invalid length: 3 octet(s)',))[:2], ()),
    # MP_REACH_NLRI and MP_UNREACH_NLRI.
    ('mp_reach_nlri', mp(mp_reach()), *same(())),
    ('mp_reach_nlri, an ipv6 next hop', mp(mp_reach(1, 1, GL)), *same(())),
    ('mp_reach_nlri ipv6', mp(mp_reach(2, 1, GL, nlri=bytes((32,)) + GL[:4])), *same(())),
    ('mp_reach_nlri ipv6, a link-local next hop', mp(mp_reach(2, 1, GL + LL, nlri=bytes((32,)) + GL[:4])), *same(())),
    ('mp_reach_nlri ipv6, two global next hops', mp(mp_reach(2, 1, GL + GL, nlri=bytes((32,)) + GL[:4])),
     *same(('[Attribute 14] next hop 2001:db8::1 is no link-local address',))[:2], ()),
    ('mp_reach_nlri reserved 1', mp(mp_reach(reserved=1, nlri=b'')), ('[Attribute 14] invalid reserved: 1',),
     Refused('[Attribute 14] invalid reserved: 1'), ()),
    ('mp_reach_nlri next hop of 5', mp(mp_reach(next_hop=bytes(5))),
     *same(('[Attribute 14] invalid next hop length: 5',))[:2], ()),
    ('mp_reach_nlri prefix 33', mp(mp_reach(nlri=bytes((33,)) + bytes(5))),
     ('[Attribute 14] NLRI invalid prefix length: 33',), (), ()),
    ('mp_reach_nlri ipv6 prefix 129', mp(mp_reach(2, 1, GL + LL, nlri=bytes((129,)) + bytes(17))),
     ('[Attribute 14] NLRI invalid prefix length: 129',), Refused('[Attribute 14] NLRI invalid prefix length: 129'),
     ()),
    ('mp_reach_nlri of 3', mp(attr(0x80, 14, b'\x00\x01\x01')), ('[Attribute 14] invalid length: 3 octet(s)',),
     Refused('[Attribute 14] invalid length: 3 octet(s)'), Refused('[Attribute 14] invalid length: 3 octet(s)')),
    ('mp_reach_nlri next hop past', mp(attr(0x80, 14, b'\x00\x01\x01\x04\x0a\x00')),
     ('[Attribute 14] next hop length 4 past the attribute',),
     Refused('[Attribute 14] next hop length 4 past the attribute'),
     Refused('[Attribute 14] next hop length 4 past the attribute')),
    ('mp_reach_nlri afi 3', mp(mp_reach(3, 1, bytes(4), nlri=b'\x01\x02')), *same(())),
    ('mp_unreach_nlri', unreach(b'\x00\x01\x01' + NLRI), *same(())),
    ('mp_unreach_nlri of no routes', unreach(b'\x00\x01\x01'), *same(())),
    ('mp_unreach_nlri ipv6', unreach(b'\x00\x02\x01' + bytes((32,)) + GL[:4]), *same(())),
    ('mp_unreach_nlri afi 3', unreach(b'\x00\x03\x01\x01\x02'), *same(())),
    ('mp_unreach_nlri of 1', unreach(b'\x00', ORIGIN), ('[Attribute 15] invalid length: 1 octet(s)',),
     Refused('[Attribute 15] invalid length: 1 octet(s)'), Refused('[Attribute 15] invalid length: 1 octet(s)')),
    ('mp_unreach_nlri of 2', unreach(b'\x00\x01', ORIGIN), ('[Attribute 15] invalid length: 2 octet(s)',),
     ('[Attribute 15] invalid length: 2 octet(s)',), Refused('[Attribute 15] invalid length: 2 octet(s)')),
    ('mp_unreach_nlri prefix 33', unreach(b'\x00\x01\x01' + bytes((33,)) + bytes(5)),
     ('[Attribute 15] Withdrawn Routes invalid prefix length: 33',), (), ()),
    # Values of a format pcapkit does not decode.
    ('orf capability', open_(caps(cap(3, b'\x00\x01\x00\x01\x01\x40\x03'))), *same(())),
    ('orf capability of 1', open_(caps(cap(3, b'\x00'))), *same(())),
    ('orf capability, a count past', open_(caps(cap(3, b'\x00\x01\x00\x01\x05\x40\x03'))), *same(())),
    ('extended next hop capability of 1', open_(caps(cap(5, b'\x00'))), *same(())),
    ('role capability of 0', open_(caps(cap(9))), *same(())),
    ('attribute 22 of 3', extra(attr(0xc0, 22, bytes(3))), *same(())),
    ('attribute 25 of 3', extra(attr(0xc0, 25, bytes(3))), *same(())),
    ('attribute 25 of 20', extra(attr(0xc0, 25, bytes(20))), *same(())),
    ('attribute 25 of 21', extra(attr(0xc0, 25, bytes(21))), *same(())),
    ('attribute 29 of 3', extra(attr(0x80, 29, bytes(3))), *same(())),
    ('attribute 99', extra(attr(0xc0, 99, b'x')), *same(())),
    # NOTIFICATION.
    ('notification', msg(3, b'\x06\x02'), *same(())),
    ('error code 0', msg(3, b'\x00\x00'), *same(('[Type 3] invalid error code: 0',))[:2], ()),
    ('error code 10', msg(3, b'\x0a\x00'), *same(('[Type 3] invalid error code: 10',))[:2], ()),
    ('error code 8', msg(3, b'\x08\x00'), (), ('[Type 3] unknown error code: 8, which Wireshark flags',), ()),
    ('error subcode unassigned', msg(3, b'\x06\x63'), ('[Type 3] invalid error subcode: 99',), (), ()),
    ('error subcode deprecated', msg(3, b'\x03\x07'), ('[Type 3] invalid error subcode: 7',), (), ()),
    ('fsm error', msg(3, b'\x05\x01'), *same(())),
    ('route-refresh message error', msg(3, b'\x07\x01\x00\x01'), *same(())),
    ('administrative shutdown communication', msg(3, b'\x06\x02\x03abc'), *same(())),
    ('unsupported capability', msg(3, b'\x02\x07\x02\x00'), *same(())),
    ('unsupported capability, empty', msg(3, b'\x02\x07'), *same(())),
    ('unsupported capability cut', msg(3, b'\x02\x07\x02'),
     (), Refused('[Type 3] Data read past the message, as Wireshark reads it'), ()),
    ('unsupported capability past', msg(3, b'\x02\x07\x41\x04\x00\x00'),
     (), Refused('[Type 3] Data read past the message, as Wireshark reads it'), ()),
    ('unsupported multiprotocol of 3', msg(3, b'\x02\x07\x01\x03\x00\x01\x00'), (), DATA, ()),
    ('unsupported graceful restart of 0', msg(3, b'\x02\x07\x40\x00'), (), DATA, ()),
    ('bad peer AS of 1', msg(3, b'\x02\x02\x01'), *same(())),
    ('bad peer AS of 4', msg(3, b'\x02\x02\x00\x00\xfd\xe9'), *same(())),
    ('bad peer AS of 5', msg(3, b'\x02\x02\x00\x00\x00\xfd\xe9'), (), DATA, ()),
    # ROUTE-REFRESH.
    ('route refresh', rr(b''), *same(())),
    ('borr', rr(b'', b'\x00\x01\x01\x01'), *same(())),
    ('borr of an entry', rr(b'\x00\x40\x00\x00', b'\x00\x01\x01\x01'),
     ('[Type 5] 4 octet(s) past the SAFI of a BoRR',), (), ()),
    ('borr of an octet', rr(b'\x00', b'\x00\x01\x01\x01'), ('[Type 5] 1 octet(s) past the SAFI of a BoRR',),
     Refused('[Type 5] 1 octet(s) past the SAFI of a BoRR'), Refused('[Type 5] 1 octet(s) past the SAFI of a BoRR')),
    ('borr of 3 octets', rr(bytes(3), b'\x00\x01\x01\x01'), ('[Type 5] 3 octet(s) past the SAFI of a BoRR',),
     Refused('[Type 5] 3 octet(s) past the SAFI of a BoRR'), Refused('[Type 5] 3 octet(s) past the SAFI of a BoRR')),
    ('eorr of an octet', rr(b'\x00', b'\x00\x01\x02\x01'), ('[Type 5] 1 octet(s) past the SAFI of a EoRR',),
     Refused('[Type 5] 1 octet(s) past the SAFI of a EoRR'), Refused('[Type 5] 1 octet(s) past the SAFI of a EoRR')),
    ('subtype 3', rr(b'', b'\x00\x01\x03\x01'), ('[Type 5] invalid message subtype: 3',), (), ()),
    ('two octets', rr(b'\x00\x00'), (), Refused(READ_PAST.format(2)), Refused(SCAPY_PAST.format(2))),
    ('an address prefix orf', rr(b'\x01\x40\x00\x00'), *same(())),
    ('a cp-orf', rr(b'\x01\x41\x00\x00'), (), (FLAGGED.format(4),), ()),
    ('a bad action', rr(b'\x01\x40\x00\x01\xc0'), (), (FLAGGED.format(5),), Refused(SCAPY_PAST.format(5))),
    ('an orf past', rr(b'\x01\x40\x00\x20' + bytes(8)), (), Refused(READ_PAST.format(12)), ()),
    ('an orf of 0, then octets', rr(b'\x01\x40\x00\x00' + bytes(3)), (), Refused(READ_PAST.format(7)), ()),
    ('a short entry', rr(b'\x01\x40\x00\x03' + bytes(3)), (), Refused(READ_PAST.format(7)),
     Refused(SCAPY_PAST.format(7))),
    ('an entry of 7', rr(b'\x01\x40\x00\x07' + bytes(7)), (), Refused(READ_PAST.format(11)), ()),
    ('a second entry short', rr(b'\x01\x40\x00\x0b' + bytes(11)), (), Refused(READ_PAST.format(15)),
     Refused(SCAPY_PAST.format(15))),
    ('an entry of a maximum length', rr(b'\x01\x40\x00\x0c' + bytes(6) + b'\x20\x00' + bytes(4)), (),
     Refused(READ_PAST.format(16)), ()),
    ('an entry of a maximum length past', rr(b'\x01\x40\x00\x0e' + bytes(6) + b'\x20\x18' + bytes(6)), (),
     Refused(READ_PAST.format(18)), Refused(SCAPY_PAST.format(18))),
    ('a cisco prefix orf short', rr(b'\x01\x80\x00\x02' + bytes(2)), (), Refused(READ_PAST.format(6)),
     Refused(SCAPY_PAST.format(6))),
    ('a cp-orf of 5', rr(b'\x01\x41\x00\x05' + bytes(5)), (), (FLAGGED.format(9),), Refused(SCAPY_PAST.format(9))),
    ('a cp-orf of 24', rr(b'\x01\x41\x00\x18' + bytes(24)), (), (FLAGGED.format(28),),
     Refused(SCAPY_PAST.format(28))),
    ('a cp-orf of afi 25', rr(b'\x01\x41\x00\x17' + bytes(23), b'\x00\x19\x00\x46'), (), (FLAGGED.format(27),),
     Refused(SCAPY_PAST.format(27))),
    ('a cp-orf of afi 25, short', rr(b'\x01\x41\x00\x10' + bytes(16), b'\x00\x19\x00\x46'), (),
     (FLAGGED.format(20),), Refused(SCAPY_PAST.format(20))),
    ('a cp-orf of afi 3, short', rr(b'\x01\x41\x00\x10' + bytes(16), b'\x00\x03\x00\x01'), (),
     (FLAGGED.format(20),), Refused(SCAPY_PAST.format(20))),
    ('another orf', rr(b'\x01\x02\x00\x01\x00'), (), (FLAGGED.format(5),), ()),
    ('another orf, then an address prefix orf', rr(b'\x01\x02\x00\x01\x00\x01\x40\x00\x00'), (),
     (FLAGGED.format(9),), ()),
    ('two orfs, the second short', rr(b'\x01\x02\x00\x00\x01\x40'), (), Refused(READ_PAST.format(6)), ()),
)

#: The mimic warnings a construction builds through (#3359), and the octets past
#: an OPEN's Optional Parameters, which no rule covers.
BUILT = re.compile(r'(which Wireshark flags|as Wireshark reads (it|them)|past the Optional Parameters)$')

#: The fields of an OPEN but its parameters.
OPEN = {'my_as': 65001, 'hold_time': 180, 'bgp_identifier': 0x0A000001}
#: The fields of the well-known attributes, as :data:`BASE` holds them.
WELL_KNOWN = [{'type': 1, 'value': {'origin': 0}}, {'type': 2, 'value': {'segments': [{'asns': [65001]}]}},
              {'type': 3, 'value': {'address': '10.0.0.1'}}]


def _segment(payload: bytes, srcport: int = 40000, dstport: int = 179) -> bytes:
    """A TCP segment carrying ``payload``, with no options."""
    return struct.pack('!HHIIBBHHH', srcport, dstport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload


def _pcap(case: unittest.TestCase, *payloads: bytes) -> str:
    """Write each payload as an Ethernet, IPv4 and TCP frame to port 179, in a
    directory ``case`` removes."""
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-bgp-')
    case.addCleanup(tmpdir.cleanup)
    name = os.path.join(tmpdir.name, 'bgp.pcap')
    with open(name, 'wb') as file:
        file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for index, payload in enumerate(payloads):
            tcp = _segment(payload)
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), index, 0, 64, 6, 0,
                                 bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
            frame = bytes(12) + b'\x08\x00' + header + tcp
            file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)
    return name


class BGPTestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: bytes, context: 'Any' = None) -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw``, check it rebuilds from its data model, and return the layer."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        layer = BGPv4(raw, context=context)
        self.assertEqual(layer.data, raw)
        self.assertEqual(BGPv4.from_data(layer.info, context=context).data, raw)
        self.assertEqual(BGPv4.from_data(layer.info.to_dict(), context=context).data, raw)
        return layer

    def assertClean(self, raw: bytes, context: 'Any' = None) -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` reads, rebuilds and makes from its fields without a warning, and return the layer."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        with self.subTest(raw=raw[:64].hex()), warnings.catch_warnings():
            warnings.simplefilter('error')
            layer = self.assertRoundTrip(raw, context)
            fields = BGPv4._make_data(layer.info)  # pylint: disable=protected-access
            self.assertEqual(BGPv4.from_fields(context=context, **fields).data, raw)
        return layer

    def assertMakes(self, raw: bytes, **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, which reads and rebuilds as made."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        with self.subTest(raw=raw[:64].hex()):
            self.assertEqual(BGPv4.from_fields(**fields).data.hex(), raw.hex())
            self.assertClean(raw)

    def assertRefuses(self, message: str, /, **fields: 'Any') -> None:  # pylint: disable=invalid-name
        """Check ``fields`` make nothing, as ``message`` says."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(message=message), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with self.assertRaises(ProtocolError) as caught:
                BGPv4.from_fields(**fields)
            self.assertEqual(str(caught.exception), f'BGP-4: {message}')

    def assertOutcome(self, raw: bytes, expected: 'Outcome',  # pylint: disable=invalid-name
                      context: 'Any' = None) -> None:
        """Check ``raw`` reads, rebuilds and builds from its fields as ``expected`` has it."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        if isinstance(expected, Refused):
            with self.assertRaises(ProtocolError) as caught:
                BGPv4(raw, context=context)
            self.assertEqual(str(caught.exception), f'BGP-4: {expected}')
            return
        messages = tuple(f'BGP-4: {message}' for message in expected)
        with collect_protocol_warnings() as parsed:
            layer = BGPv4(raw, context=context)
        self.assertEqual((layer.data, tuple(parsed)), (raw, messages))
        with collect_protocol_warnings() as rebuilt:
            data = BGPv4.from_data(layer.info, context=context).data
        self.assertEqual((data, tuple(rebuilt)), (raw, messages))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            fields = BGPv4._make_data(layer.info)  # pylint: disable=protected-access
        if any(BUILT.search(message) is None for message in messages):
            with warnings.catch_warnings(), self.assertRaises(ProtocolError) as caught:
                warnings.simplefilter('ignore')
                BGPv4.from_fields(context=context, **fields)
            self.assertIn(str(caught.exception), messages)
        else:
            with collect_protocol_warnings() as built:
                data = BGPv4.from_fields(context=context, **fields).data
            self.assertEqual((data, tuple(built)), (raw, messages))


class BGPMessageTests(BGPTestCase):
    """Each message reads as its Type's format gives it (RFC 4271 section 4)."""

    def test_open(self) -> None:
        from pcapkit.const.bgp.capability import Capability
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.bgp.optional_parameter import OptionalParameter

        raw = open_(caps(cap(2), cap(65, struct.pack('!I', 65001))))
        info = self.assertClean(raw).info
        self.assertEqual((info.marker, info.length, info.type), (MARKER, len(raw), MessageType.OPEN))
        message = info.message
        self.assertEqual((message.version, message.my_as, message.hold_time, message.bgp_identifier,
                          message.parameters_length, message.extended_length),
                         (4, 65001, 180, 0x0A000001, 10, None))
        (parameter,) = message.parameters
        self.assertEqual((parameter.type, parameter.length), (OptionalParameter.Capabilities, 8))
        self.assertEqual([(item.code, item.length) for item in parameter.value],
                         [(Capability.Route_Refresh_Capability_for_BGP_4, 0),
                          (Capability.Support_for_4_octet_AS_number_capability, 4)])

    def test_the_octets_past_the_parameters(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.assertEqual(self.assertRoundTrip(open_(tail=b'\x00\x00')).info.message.remainder, b'\x00\x00')

    def test_an_open_of_the_extended_format(self) -> None:
        raw = open_ext(ext_param(2, cap(65, struct.pack('!I', 65001))))
        message = self.assertClean(raw).info.message
        self.assertEqual((message.parameters_length, message.extended_length, message.parameters[0].length),
                         (255, 9, 6))
        self.assertEqual(message.parameters[0].value[0].value.asn, 65001)
        self.assertEqual(self.assertClean(open_ext()).info.message.parameters, ())

    def test_update(self) -> None:
        from pcapkit.const.bgp.path_attribute import PathAttribute

        message = self.assertClean(update(withdrawn=bytes((16, 10, 1)))).info.message
        self.assertEqual((message.withdrawn_routes_length, message.total_path_attribute_length), (3, len(BASE)))
        self.assertEqual([(prefix.length, prefix.prefix) for prefix in message.withdrawn_routes],
                         [(16, ipaddress.IPv4Network('10.1.0.0/16'))])
        self.assertEqual([attribute.type for attribute in message.path_attributes],
                         [PathAttribute.ORIGIN, PathAttribute.AS_PATH, PathAttribute.NEXT_HOP])
        self.assertEqual([(prefix.length, prefix.prefix) for prefix in message.nlri],
                         [(24, ipaddress.IPv4Network('192.0.2.0/24'))])

    def test_notification(self) -> None:
        from pcapkit.const.bgp.cease import Cease
        from pcapkit.const.bgp.error_code import ErrorCode

        message = self.assertClean(msg(3, b'\x06\x02\x03abc')).info.message
        self.assertEqual((message.code, message.subcode, message.data),
                         (ErrorCode.Cease, Cease.Administrative_Shutdown, b'\x03abc'))
        self.assertIs(type(message.subcode), Cease)
        # NOTE: IANA keeps no subcodes of Send Hold Timer Expired.
        message = self.assertClean(msg(3, b'\x08\x05')).info.message
        self.assertEqual((message.code, message.subcode), (ErrorCode.Send_Hold_Timer_Expired, 5))
        self.assertIs(type(message.subcode), int)

    def test_keepalive(self) -> None:
        self.assertEqual(self.assertClean(KEEPALIVE).info.message, b'')

    def test_route_refresh(self) -> None:
        from pcapkit.const.bgp.route_refresh_subtype import RouteRefreshSubtype

        for raw, subtype in ((rr(b''), RouteRefreshSubtype.Route_Refresh),
                             (rr(b'', b'\x00\x02\x01\x01'), RouteRefreshSubtype.BoRR),
                             (rr(b'', b'\x00\x02\x02\x01'), RouteRefreshSubtype.EoRR),
                             (rr(b'\x01\x40\x00\x00'), RouteRefreshSubtype.Route_Refresh)):
            message = self.assertClean(raw).info.message
            self.assertEqual((message.afi, message.subtype, message.safi, message.data),
                             (raw[20], subtype, 1, raw[23:]))

    def test_a_type_of_no_format_keeps_its_octets(self) -> None:
        with mimic('wireshark'):
            self.assertEqual(self.assertClean(msg(6, b'\x02\x00\x00')).info.message, b'\x02\x00\x00')


class BGPCapabilityTests(BGPTestCase):
    """Each capability reads as its code's format gives it (RFC 5492 section 4)."""

    def capability(self, raw: bytes) -> 'Any':
        """The value of the capability ``raw``, in an OPEN that reads clean."""
        return self.assertClean(open_(caps(raw))).info.message.parameters[0].value[0].value

    def test_multiprotocol_extensions(self) -> None:
        from pcapkit.const.bgp.afi import AFI

        value = self.capability(cap(1, b'\x00\x02\x00\x01'))
        self.assertEqual((value.afi, value.reserved, value.safi), (AFI.IP6, 0, 1))

    def test_capabilities_of_no_value(self) -> None:
        for code in (2, 6, 70):
            with self.subTest(code=code):
                self.assertEqual(self.capability(cap(code)), b'')

    def test_graceful_restart(self) -> None:
        value = self.capability(cap(64, b'\x80\x78\x00\x01\x01\x80\x00\x02\x01\x00'))
        self.assertEqual((value.restart_flags, value.restart_time), (8, 120))
        self.assertEqual([(family.afi, family.safi, family.flags) for family in value.families],
                         [(1, 1, 0x80), (2, 1, 0)])

    def test_four_octet_as(self) -> None:
        self.assertEqual(self.capability(cap(65, struct.pack('!I', 4200000000))).asn, 4200000000)

    def test_add_path(self) -> None:
        value = self.capability(cap(69, b'\x00\x01\x01\x01\x00\x02\x01\x03'))
        self.assertEqual([(family.afi, family.safi, family.send_receive) for family in value.families],
                         [(1, 1, 1), (2, 1, 3)])

    def test_a_capability_of_no_format_keeps_its_octets(self) -> None:
        self.assertEqual(self.capability(cap(3, b'\x00\x01\x00\x01\x01\x40\x03')), b'\x00\x01\x00\x01\x01\x40\x03')


class BGPAttributeTests(BGPTestCase):
    """Each path attribute reads as its Type Code's format gives it (RFC 4271 section 4.3)."""

    def attribute(self, raw: bytes) -> 'Any':
        """The attribute ``raw``, after the well-known ones of an UPDATE that reads clean."""
        return self.assertClean(extra(raw)).info.message.path_attributes[-1]

    def test_the_well_known_attributes(self) -> None:
        from pcapkit.const.bgp.as_path_segment import ASPathSegment
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.const.bgp.path_attribute import PathAttribute

        origin, as_path, next_hop = self.assertClean(update()).info.message.path_attributes
        self.assertEqual((origin.optional, origin.transitive, origin.partial, origin.extended_length, origin.unused,
                          origin.type, origin.length), (False, True, False, False, 0, PathAttribute.ORIGIN, 1))
        self.assertEqual(origin.value.origin, Origin.IGP)
        self.assertEqual(as_path.value.asn_length, 2)
        self.assertEqual([(segment.type, segment.length, segment.asns) for segment in as_path.value.segments],
                         [(ASPathSegment.AS_SEQUENCE, 1, (65001,))])
        self.assertEqual(next_hop.value.address, ipaddress.IPv4Address('10.0.0.1'))

    def test_integers(self) -> None:
        for code, flags in ((4, 0x80), (5, 0x40), (9, 0x80), (35, 0xc0)):
            with self.subTest(code=code):
                self.assertEqual(self.attribute(attr(flags, code, struct.pack('!I', 100))).value.value, 100)

    def test_atomic_aggregate(self) -> None:
        self.assertEqual(self.attribute(attr(0x40, 6, b'')).value, b'')

    def test_aggregators(self) -> None:
        value = self.attribute(attr(0xc0, 7, b'\xfd\xe9\x0a\x00\x00\x02')).value
        self.assertEqual((value.asn, value.address, value.asn_length), (65001, ipaddress.IPv4Address('10.0.0.2'), 2))
        value = self.attribute(attr(0xc0, 18, struct.pack('!I', 4200000000) + b'\x0a\x00\x00\x02')).value
        self.assertEqual((value.asn, value.address, value.asn_length),
                         (4200000000, ipaddress.IPv4Address('10.0.0.2'), 4))

    def test_communities(self) -> None:
        self.assertEqual(self.attribute(attr(0xc0, 8, b'\xfd\xe9\x00\x64\xff\xff\xff\x01')).value.communities,
                         (0xFDE90064, 0xFFFFFF01))
        self.assertEqual(self.attribute(attr(0x80, 10, b'\x0a\x00\x00\x01')).value.cluster_ids, (0x0A000001,))
        self.assertEqual(self.attribute(attr(0xc0, 16, bytes(range(16)))).value.communities,
                         (bytes(range(8)), bytes(range(8, 16))))
        value = self.attribute(attr(0xc0, 32, bytes(range(12)))).value
        self.assertEqual([(item.global_administrator, item.local_data_1, item.local_data_2)
                          for item in value.communities], [(0x00010203, 0x04050607, 0x08090A0B)])

    def test_as4_path(self) -> None:
        value = self.attribute(attr(0xc0, 17, b'\x02\x01' + struct.pack('!I', 4200000000))).value
        self.assertEqual((value.asn_length, value.segments[0].asns), (4, (4200000000,)))

    def test_mp_reach_nlri(self) -> None:
        from pcapkit.const.bgp.afi import AFI

        value = self.assertClean(mp(mp_reach(2, 1, GL + LL, nlri=bytes((32,)) + GL[:4]))).info.message \
            .path_attributes[2].value
        self.assertEqual((value.afi, value.safi, value.next_hop_length, value.next_hop, value.reserved),
                         (AFI.IP6, 1, 32, (ipaddress.IPv6Address(GL), ipaddress.IPv6Address(LL)), 0))
        self.assertEqual([(prefix.length, prefix.prefix) for prefix in value.nlri],
                         [(32, ipaddress.IPv6Network('2001:db8::/32'))])
        value = self.assertClean(mp(mp_reach(3, 1, bytes(4), nlri=b'\x01\x02'))).info.message.path_attributes[2].value
        self.assertEqual((value.afi, value.next_hop, value.nlri), (AFI.NSAP, bytes(4), b'\x01\x02'))

    def test_mp_unreach_nlri(self) -> None:
        from pcapkit.const.bgp.afi import AFI

        value = self.assertClean(unreach(b'\x00\x02\x01' + bytes((32,)) + GL[:4])).info.message \
            .path_attributes[0].value
        self.assertEqual((value.afi, value.safi), (AFI.IP6, 1))
        self.assertEqual([(prefix.length, prefix.prefix) for prefix in value.withdrawn_routes],
                         [(32, ipaddress.IPv6Network('2001:db8::/32'))])

    def test_an_attribute_of_no_format_keeps_its_octets(self) -> None:
        attribute = self.attribute(attr(0xd0, 99, b'xyz'))
        self.assertEqual((attribute.optional, attribute.transitive, attribute.partial, attribute.extended_length,
                          attribute.length, attribute.value), (True, True, False, True, 3, b'xyz'))

    def test_the_trailing_bits_of_a_prefix(self) -> None:
        (prefix,) = self.assertClean(update(nlri=bytes((23, 192, 0, 3)))).info.message.nlri
        self.assertEqual((prefix.length, prefix.prefix, prefix.trailing),
                         (23, ipaddress.IPv4Network('192.0.2.0/23'), 1))


class BGPMakeTests(BGPTestCase):
    """A message is made from its fields, as its Type's format gives them."""

    def test_the_defaults(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        self.assertEqual(BGPv4.from_fields().data, KEEPALIVE)
        for type_, raw in ((2, msg(2, bytes(4))), (3, msg(3, b'\x06\x00')), (5, rr(b''))):
            with self.subTest(type=type_):
                self.assertMakes(raw, type=type_)
        self.assertRefuses('[Type 1] invalid My Autonomous System: 0', type=1)

    def test_messages(self) -> None:
        self.assertMakes(open_(caps(cap(1, b'\x00\x01\x00\x01'), cap(2), cap(65, struct.pack('!I', 65001)))), type=1,
                         message=dict(OPEN, parameters=[{'type': 2, 'value': [
                             {'code': 1, 'value': {'afi': 1, 'safi': 1}}, {'code': 2},
                             {'code': 65, 'value': {'asn': 65001}}]}]))
        self.assertMakes(update(withdrawn=bytes((16, 10, 1))), type=2,
                         message={'withdrawn_routes': [{'prefix': '10.1.0.0/16'}], 'path_attributes': WELL_KNOWN,
                                  'nlri': [{'prefix': '192.0.2.0/24'}]})
        self.assertMakes(msg(3, b'\x06\x02\x03abc'), type=3, message={'code': 6, 'subcode': 2, 'data': b'\x03abc'})
        self.assertMakes(rr(b'', b'\x00\x02\x01\x01'), type=5, message={'afi': 2, 'subtype': 1, 'safi': 1})
        self.assertMakes(KEEPALIVE + KEEPALIVE, payload=KEEPALIVE)

    def test_an_open_of_the_extended_format(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        self.assertMakes(open_ext(ext_param(2, cap(65, struct.pack('!I', 65001)))), type=1,
                         message=dict(OPEN, extended_length=9,
                                      parameters=[{'type': 2, 'value': [{'code': 65, 'value': {'asn': 65001}}]}]))
        # NOTE: Parameters that do not fit the other format take the extended one.
        message = BGPv4.from_fields(type=1, message=dict(OPEN, parameters=[{'type': 2, 'value': [
            {'code': 3, 'value': bytes(200)}, {'code': 3, 'value': bytes(200)}]}])).info.message
        self.assertEqual((message.parameters_length, message.extended_length, message.parameters[0].length),
                         (255, 407, 404))

    def test_capabilities(self) -> None:
        for raw, value in ((cap(1, b'\x00\x02\x00\x01'), {'afi': 2, 'safi': 1}),
                           (cap(2), b''),
                           (cap(64, b'\x80\x78\x00\x01\x01\x80'),
                            {'restart_flags': 8, 'restart_time': 120,
                             'families': [{'afi': 1, 'safi': 1, 'flags': 0x80}]}),
                           (cap(65, struct.pack('!I', 65001)), {'asn': 65001}),
                           (cap(69, b'\x00\x01\x01\x03'), {'families': [{'afi': 1, 'safi': 1, 'send_receive': 3}]}),
                           (cap(70), {}),
                           (cap(3, b'\x00\x01'), b'\x00\x01')):
            self.assertMakes(open_(caps(raw)), type=1,
                             message=dict(OPEN, parameters=[{'type': 2, 'value': [{'code': raw[0], 'value': value}]}]))

    def test_attributes(self) -> None:
        for raw, value in ((attr(0x80, 4, struct.pack('!I', 100)), {'value': 100}),
                           (attr(0x40, 5, struct.pack('!I', 100)), {'value': 100}),
                           (attr(0x40, 6, b''), {}),
                           (attr(0xc0, 7, b'\xfd\xe9\x0a\x00\x00\x02'), {'asn': 65001, 'address': '10.0.0.2'}),
                           (attr(0xc0, 8, b'\xfd\xe9\x00\x64'), {'communities': [0xFDE90064]}),
                           (attr(0x80, 9, b'\x0a\x00\x00\x02'), {'value': 0x0A000002}),
                           (attr(0x80, 10, b'\x0a\x00\x00\x02'), {'cluster_ids': [0x0A000002]}),
                           (attr(0xc0, 16, b'\x00\x02' + bytes(6)), {'communities': [b'\x00\x02' + bytes(6)]}),
                           (attr(0xc0, 17, b'\x02\x01\x00\x00\xfd\xe9'), {'segments': [{'asns': [65001]}]}),
                           (attr(0xc0, 18, b'\x00\x00\xfd\xe9\x0a\x00\x00\x02'), {'asn': 65001, 'address': '10.0.0.2'}),
                           (attr(0xc0, 32, bytes(range(12))), {'communities': [
                               {'global_administrator': 0x00010203, 'local_data_1': 0x04050607,
                                'local_data_2': 0x08090A0B}]}),
                           (attr(0xc0, 35, struct.pack('!I', 65001)), {'value': 65001}),
                           (attr(0xc0, 99, b'xyz'), b'xyz'),
                           (attr(0xd0, 99, bytes(300)), bytes(300))):
            self.assertMakes(extra(raw), type=2, message={
                'path_attributes': [*WELL_KNOWN, {'type': raw[1], 'value': value}],
                'nlri': [{'prefix': '192.0.2.0/24'}]})
        self.assertMakes(update(attr(0x50, 1, b'\x00') + AS_PATH + NEXT_HOP), type=2, message={
            'path_attributes': [{'type': 1, 'value': {'origin': 0}, 'optional': 0, 'transitive': 1, 'partial': 0,
                                 'extended_length': 1, 'unused': 0}, *WELL_KNOWN[1:]],
            'nlri': [{'prefix': '192.0.2.0/24'}]})

    def test_multiprotocol_attributes(self) -> None:
        origin_path = WELL_KNOWN[:2]
        for raw, value in ((mp_reach(), {'next_hop': '10.0.0.1', 'nlri': [{'prefix': '192.0.2.0/24'}]}),
                           (mp_reach(), {'next_hop': b'\x0a\x00\x00\x01', 'nlri': [{'prefix': '192.0.2.0/24'}]}),
                           (mp_reach(2, 1, GL + LL, nlri=bytes((32,)) + GL[:4]),
                            {'afi': 2, 'next_hop': ['2001:db8::1', 'fe80::1'], 'nlri': [{'prefix': '2001:db8::/32'}]}),
                           (mp_reach(3, 1, bytes(4), nlri=b'\x01\x02'),
                            {'afi': 3, 'next_hop': bytes(4), 'nlri': b'\x01\x02'})):
            self.assertMakes(mp(raw), type=2, message={'path_attributes': [*origin_path, {'type': 14, 'value': value}]})
        for value, routes in ((b'\x00\x01\x01' + NLRI, [{'prefix': '192.0.2.0/24'}]),
                              (b'\x00\x03\x01\x01\x02', b'\x01\x02')):
            self.assertMakes(unreach(value), type=2, message={'path_attributes': [
                {'type': 15, 'value': {'afi': value[1], 'withdrawn_routes': routes}}]})

    def test_prefixes(self) -> None:
        self.assertMakes(update(nlri=bytes((23, 192, 0, 3))), type=2, message={
            'path_attributes': WELL_KNOWN, 'nlri': [{'prefix': '192.0.2.0/23', 'length': 23, 'trailing': 1}]})

    def test_a_member_or_an_integer(self) -> None:
        from pcapkit.const.bgp.afi import AFI
        from pcapkit.const.bgp.capability import Capability
        from pcapkit.const.bgp.error_code import ErrorCode
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.bgp.optional_parameter import OptionalParameter
        from pcapkit.const.bgp.origin import Origin
        from pcapkit.const.bgp.path_attribute import PathAttribute

        self.assertMakes(open_(caps(cap(2))), type=MessageType.OPEN, message=dict(OPEN, parameters=[
            {'type': OptionalParameter.Capabilities,
             'value': [{'code': Capability.Route_Refresh_Capability_for_BGP_4}]}]))
        self.assertMakes(update(), type=MessageType.UPDATE, message={'path_attributes': [
            {'type': PathAttribute.ORIGIN, 'value': {'origin': Origin.IGP}}, *WELL_KNOWN[1:]],
            'nlri': [{'prefix': '192.0.2.0/24'}]})
        self.assertMakes(msg(3, b'\x06\x00'), type=MessageType.NOTIFICATION, message={'code': ErrorCode.Cease})
        self.assertMakes(rr(b''), type=MessageType.ROUTE_REFRESH, message={'afi': AFI.IP})
        self.assertRefuses("invalid type: 'OPEN'", type='OPEN')

    def test_a_data_model_makes_its_message(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for raw in (open_(caps(cap(2))), update(), msg(3, b'\x06\x02'), rr(b'')):
            with self.subTest(raw=raw.hex()):
                info = BGPv4(raw).info
                self.assertEqual(BGPv4.from_fields(type=info.type, message=info.message).data, raw)

    def test_a_key_its_builder_never_reads_is_refused(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaises(UnexpectedKeyword):
            BGPv4.from_fields(type=1, message=dict(OPEN, bogus=0))

    def test_what_does_not_fit_is_refused(self) -> None:
        refusals = (
            ('[Type 4] no constructor; give its octets', {'message': {'x': 1}}),
            ('[Type 9] no constructor; give its octets', {'type': 9, 'message': {'x': 1}}),
            ('[Type 4] invalid message: 1', {'message': 1}),
            ('length 20 is not the 19 octet(s) of the message', {'total_length': 20}),
            ("invalid marker: must be 16 octets, not b'\\xff'", {'marker': b'\xff'}),
            ('[Type 1] Non-Ext OP Len 0 in the extended format',
             {'type': 1, 'message': dict(OPEN, parameters_length=0, extended_length=0)}),
            ('[Type 1] Extended Opt. Parm. Length 5 is not the 0 octet(s) of the parameters',
             {'type': 1, 'message': dict(OPEN, extended_length=5)}),
            ('[Type 1] Opt Parm Len 5 is not the 0 octet(s) of the parameters',
             {'type': 1, 'message': dict(OPEN, parameters_length=5)}),
            ("[Type 1] invalid parameter: {'value': b''}",
             {'type': 1, 'message': dict(OPEN, parameters=[{'value': b''}])}),
            ('[Parameter 1] invalid value: 5',
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 1, 'value': 5}])}),
            ('[Parameter 1] invalid length: 3, where the value is 2 octets',
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 1, 'value': b'ab', 'length': 3}])}),
            ('[Parameter 1] 256 octets, over 255',
             {'type': 1, 'message': dict(OPEN, parameters_length=255, parameters=[{'type': 1, 'value': bytes(256)}])}),
            ('[Type 1] a first parameter of Type 255 reads as the extended format',
             {'type': 1, 'message': dict(OPEN, parameters_length=2, parameters=[{'type': 255, 'value': b''}])}),
            ("[Type 1] remainder invalid: 'x'", {'type': 1, 'message': dict(OPEN, remainder='x')}),
            ("[Parameter 2] invalid capability: {'value': b''}",
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 2, 'value': [{'value': b''}]}])}),
            ('[Capability 3] 256 octets, over 255',
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 2, 'value': [{'code': 3, 'value': bytes(256)}]}])}),
            ('[Capability 3] invalid length: 1, where the value is 2 octets',
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 2, 'value': [
                 {'code': 3, 'value': b'ab', 'length': 1}]}])}),
            ('[Capability 1] invalid value: 5',
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 2, 'value': [{'code': 1, 'value': 5}]}])}),
            ('[Capability 3] no constructor; give its octets',
             {'type': 1, 'message': dict(OPEN, parameters=[{'type': 2, 'value': [{'code': 3, 'value': {'a': 1}}]}])}),
            ('[Type 2] Withdrawn Routes Length 3 is not the 0 octet(s) it counts',
             {'type': 2, 'message': {'withdrawn_routes_length': 3}}),
            ('[Type 2] Total Path Attribute Length 3 is not the 0 octet(s) it counts',
             {'type': 2, 'message': {'total_path_attribute_length': 3}}),
            ("[Type 2] invalid path attribute: {'value': b''}",
             {'type': 2, 'message': {'path_attributes': [{'value': b''}]}}),
            ('[Attribute 99] 256 octets, over 255',
             {'type': 2, 'message': {'path_attributes': [{'type': 99, 'value': bytes(256), 'extended_length': 0}]}}),
            ('[Attribute 99] invalid length: 3, where the value is 2 octets',
             {'type': 2, 'message': {'path_attributes': [{'type': 99, 'value': b'ab', 'length': 3}]}}),
            ('[Attribute 99] no constructor; give its octets',
             {'type': 2, 'message': {'path_attributes': [{'type': 99, 'value': {'a': 1}}]}}),
            ('[Attribute 1] invalid value: 5', {'type': 2, 'message': {'path_attributes': [{'type': 1, 'value': 5}]}}),
            ('[Attribute 17] invalid AS number length: 2, not 4',
             {'type': 2, 'message': {'path_attributes': [{'type': 17, 'value': {'asn_length': 2}}]}}),
            ('[Attribute 18] invalid AS number length: True, not 4',
             {'type': 2, 'message': {'path_attributes': [{'type': 18, 'value': {'asn_length': True}}]}}),
            ('[Attribute 2] invalid AS number length: 3',
             {'type': 2, 'message': {'path_attributes': [{'type': 2, 'value': {'asn_length': 3}}]}}),
            ('[Attribute 7] AS numbers of 4 octets, not the 2 of the message',
             {'type': 2, 'message': {'path_attributes': [{'type': 2, 'value': {'asn_length': 2}},
                                                         {'type': 7, 'value': {'asn_length': 4}}]}}),
            ('[Attribute 2] 256 AS numbers in a segment, over 255',
             {'type': 2, 'message': {'path_attributes': [{'type': 2, 'value': {'segments': [{'asns': [1] * 256}]}}]}}),
            ('[Attribute 2] invalid segment length: 3, where it holds 2',
             {'type': 2, 'message': {'path_attributes': [{'type': 2, 'value': {'segments': [
                 {'asns': [1, 2], 'length': 3}]}}]}}),
            ('invalid [Attribute 2] AS number: 65536',
             {'type': 2, 'message': {'path_attributes': [{'type': 2, 'value': {'segments': [{'asns': [65536]}]}}]}}),
            ('[Attribute 14] next hop length 5 is not the 4 octet(s) of the next hop',
             {'type': 2, 'message': {'path_attributes': [{'type': 14, 'value': {'next_hop_length': 5,
                                                                                'next_hop': '10.0.0.1'}}]}}),
            ("[Attribute 14] invalid next hop: '10.0.0.1'",
             {'type': 2, 'message': {'path_attributes': [{'type': 14, 'value': {'afi': 2, 'next_hop': '10.0.0.1'}}]}}),
            ("[Attribute 14] invalid next hop: ['10.0.0.1', '10.0.0.2']",
             {'type': 2, 'message': {'path_attributes': [{'type': 14, 'value': {'next_hop': ['10.0.0.1',
                                                                                             '10.0.0.2']}}]}}),
            ("[Attribute 14] next hop invalid: 'x'",
             {'type': 2, 'message': {'path_attributes': [{'type': 14, 'value': {'afi': 3, 'next_hop': 'x'}}]}}),
            ("[Type 2] NLRI invalid prefix: 'x'", {'type': 2, 'message': {'nlri': [{'prefix': 'x'}]}}),
            ('[Type 2] NLRI prefix length 23 is not that of 192.0.2.0/24',
             {'type': 2, 'message': {'nlri': [{'prefix': '192.0.2.0/24', 'length': 23}]}}),
            ('[Type 2] NLRI Path Identifiers on some prefixes of the family only',
             {'type': 2, 'message': {'nlri': [{'prefix': '192.0.2.0/24', 'path_id': 1}, {'prefix': '192.0.3.0/24'}]}}),
            ('[Type 2] NLRI trailing bits 0x2 past those of 192.0.2.0/23',
             {'type': 2, 'message': {'nlri': [{'prefix': '192.0.2.0/23', 'trailing': 2}]}}),
            ('[Type 2] NLRI trailing bits 0x1 past those of 192.0.2.0/24',
             {'type': 2, 'message': {'nlri': [{'prefix': '192.0.2.0/24', 'trailing': 1}]}}),
            ("[Type 2] NLRI invalid: 'x'", {'type': 2, 'message': {'nlri': 'x'}}),
            ('[Type 2] NLRI invalid entry: 1', {'type': 2, 'message': {'nlri': [1]}}),
            ("[Type 3] data invalid: 'x'", {'type': 3, 'message': {'data': 'x'}}),
        )
        for message, fields in refusals:
            self.assertRefuses(message, **fields)


class BGPMimicTests(BGPTestCase):
    """Each case reads, rebuilds and builds as each value of ``PCAPKIT_MIMIC`` has it."""

    def test_each_engine(self) -> None:
        for label, raw, unset, wireshark, scapy in CASES:
            for value, expected in ((None, unset), ('dpkt', unset), ('wireshark', wireshark), ('scapy', scapy)):
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertOutcome(raw, expected)


class BGPChainTests(BGPTestCase):
    """Further messages in a segment are further layers (#2536)."""

    def test_messages_in_one_segment(self) -> None:
        from pcapkit.const.bgp.message_type import MessageType

        layer = self.assertRoundTrip(update() + KEEPALIVE + open_())
        self.assertEqual(str(layer.protochain), 'BGP-4:BGP-4:BGP-4')
        self.assertEqual((layer.length, layer.payload.length, layer.payload.payload.type),
                         (len(update()), 19, MessageType.OPEN))

    def test_what_opens_no_whole_message_stays_raw(self) -> None:
        for tail in (KEEPALIVE[:5], KEEPALIVE[:18], msg(4, length=40)):
            with self.subTest(tail=tail.hex()):
                layer = self.assertRoundTrip(update() + tail)
                self.assertEqual(str(layer.protochain), 'BGP-4:Raw')
                self.assertEqual(layer.payload.data, tail)

    def test_a_further_message_refused_keeps_its_error(self) -> None:
        layer = self.assertRoundTrip(update() + msg(4, length=18) + bytes(3))
        self.assertEqual(str(layer.protochain), 'BGP-4:Raw')
        self.assertEqual(layer.payload.info.error, 'BGP-4: invalid length: 18')

    def test_a_marker_after_another(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        raw = KEEPALIVE + msg(4, marker=bytes(16))
        for value, chain, warned in ((None, 'BGP-4:BGP-4', [f'BGP-4: {ZERO}']), ('dpkt', 'BGP-4:BGP-4', [f'BGP-4: {ZERO}']),
                                     ('wireshark', 'BGP-4:BGP-4', [f'BGP-4: {ZERO}']), ('scapy', 'BGP-4:Raw', [])):
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = BGPv4(raw)
                self.assertEqual((str(layer.protochain), messages, layer.data), (chain, warned, raw))
        with mimic('scapy'):
            self.assertEqual(BGPv4(raw).payload.info.error, f'BGP-4: {ZERO}')

    def test_a_stop_at_the_layer(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for kwargs in ({'layer': 'Application'}, {'protocol': 'BGP'}):
            with self.subTest(**kwargs):
                self.assertEqual(str(BGPv4(update() + KEEPALIVE, **kwargs).protochain), 'BGP-4:Raw')


class BGPContextTests(BGPTestCase):
    """A ``BGPContext`` gives the state of the session the messages are read under."""

    def test_its_state(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        context = BGPContext(version=4, four_octet_as=True, extended_message=False, add_path=[(1, 1), (2, 1), (1, 1)])
        self.assertEqual((context.version, context.four_octet_as, context.extended_message, context.add_path),
                         (4, True, False, frozenset({(1, 1), (2, 1)})))
        self.assertEqual(repr(context), 'BGPContext(version=4, four_octet_as=True, extended_message=False, '
                                        'add_path=[(1, 1), (2, 1)])')
        self.assertEqual(repr(BGPContext()),
                         'BGPContext(version=None, four_octet_as=None, extended_message=None, add_path=[])')
        self.assertEqual(BGPContext.protocol(), ('BGP', 'BGP-3', 'BGP-4'))

    def test_a_state_of_no_meaning_is_refused(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.utilities.exceptions import ProtocolError

        for kwargs, message in (({'four_octet_as': 1}, 'invalid four_octet_as: 1'),
                                ({'extended_message': 'yes'}, "invalid extended_message: 'yes'"),
                                ({'add_path': [(1,)]}, 'invalid add_path family: (1,)'),
                                ({'add_path': [[1, 1]]}, 'invalid add_path family: [1, 1]'),
                                ({'add_path': [(True, 1)]}, 'invalid add_path family: (True, 1)'),
                                ({'add_path': [(1, 1.0)]}, 'invalid add_path family: (1, 1.0)'),
                                ({'add_path': [(0x10000, 1)]}, 'invalid add_path family: (65536, 1)'),
                                ({'add_path': [(1, 256)]}, 'invalid add_path family: (1, 256)')):
            with self.subTest(**kwargs), self.assertRaises(ProtocolError) as caught:
                BGPContext(**kwargs)
            self.assertEqual(str(caught.exception), f'BGP: {message}')

    def test_the_width_of_an_as_number(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        raw = path(EITHER)
        self.assertEqual(self.assertClean(raw).info.message.path_attributes[1].value, EITHER)
        for four, width, segments in ((False, 2, [(2, (65001, 65002)), (1, (65003,))]),
                                      (True, 4, [(2, (0xFDE9FDEA, 0x0201FDEB))])):
            with self.subTest(four_octet_as=four):
                value = self.assertClean(raw, BGPContext(four_octet_as=four)).info.message.path_attributes[1].value
                self.assertEqual((value.asn_length, [(segment.length, segment.asns) for segment in value.segments]),
                                 (width, segments))
        self.assertOutcome(path(b'\x02\x01\x00\x00\xfd\xe9'),
                           ('[Attribute 2] invalid AS path: 6 octet(s) at 2-octet AS numbers',),
                           BGPContext(four_octet_as=False))
        self.assertOutcome(path(b'\x02\x01\x00\x00\xfd\xe9', attr(0xc0, 7, b'\x00\x00\xfd\xe9\x0a\x00\x00\x01')),
                           ('[Attribute 2] invalid AS path: 6 octet(s) at 2-octet AS numbers',
                            '[Attribute 7] invalid length: 8 octet(s)'), BGPContext(four_octet_as=False))

    def test_the_bgp_extended_message(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        raw = extra(attr(0xd0, 99, bytes(4150)))
        for value in (None, 'dpkt'):
            with self.subTest(mimic=value), mimic(value):
                self.assertOutcome(raw, (f'[Type 2] invalid length: {len(raw)}, with no BGP Extended Message',),
                                   BGPContext(extended_message=False))
        for value in ('wireshark', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                self.assertOutcome(raw, (), BGPContext(extended_message=False))
        for state in (None, True):
            with self.subTest(extended_message=state):
                self.assertClean(raw, BGPContext(extended_message=state))

    def test_path_identifiers(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        raw = update(nlri=b'\x00\x00\x00\x07' + NLRI)
        context = BGPContext(add_path=[(1, 1)])
        (prefix,) = self.assertClean(raw, context).info.message.nlri
        self.assertEqual((prefix.path_id, prefix.length, prefix.prefix), (7, 24, ipaddress.IPv4Network('192.0.2.0/24')))
        raw = mp(mp_reach(2, 1, GL, nlri=b'\x00\x00\x00\x07' + bytes((32,)) + GL[:4]))
        value = self.assertClean(raw, BGPContext(add_path=[(2, 1)])).info.message.path_attributes[2].value
        self.assertEqual([(prefix.path_id, prefix.length) for prefix in value.nlri], [(7, 32)])
        # NOTE: A construction reads back at the Path Identifiers it built, not the context's.
        built = BGPv4.from_fields(type=2, message={'path_attributes': WELL_KNOWN,
                                                 'nlri': [{'prefix': '192.0.2.0/24', 'path_id': 7}]})
        self.assertEqual(built.data, update(nlri=b'\x00\x00\x00\x07' + NLRI))
        self.assertEqual(built.info.message.nlri[0].path_id, 7)

    def test_a_path_identifier_wireshark_flags(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        with mimic('wireshark'):
            self.assertOutcome(update(nlri=b'\x00\x00\x00\x01\x17\xc0\x00\x03'),
                               ('[Type 2] NLRI flagged, as Wireshark reads them',), BGPContext(add_path=[(1, 1)]))

    def test_a_prefix_cut_after_its_path_identifier(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        context = BGPContext(add_path=[(1, 1)])
        for nlri, offset in ((b'\x00\x00\x00\x01', 0), (b'\x00\x00\x00\x01' + NLRI + b'\x00\x00', 8)):
            message = f'[Type 2] NLRI prefix cut at octet {offset}'
            for value, expected in ((None, (message,)), ('dpkt', (message,)), ('wireshark', Refused(message)),
                                    ('scapy', ())):
                with self.subTest(offset=offset, mimic=value), mimic(value):
                    self.assertOutcome(update(nlri=nlri), expected, context)

    def test_a_construction_takes_the_width_it_builds_at(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        attributes = [WELL_KNOWN[0], {'type': 2, 'value': {'segments': [{'asns': [65001]}], 'asn_length': 4}},
                      WELL_KNOWN[2], {'type': 7, 'value': {'asn': 65001, 'address': '10.0.0.1'}}]
        built = BGPv4.from_fields(type=2, message={'path_attributes': attributes, 'nlri': [{'prefix': '192.0.2.0/24'}]})
        raw = path(b'\x02\x01\x00\x00\xfd\xe9', attr(0xc0, 7, b'\x00\x00\xfd\xe9\x0a\x00\x00\x01'))
        self.assertEqual(built.data, raw)
        self.assertEqual(built.info.message.path_attributes[3].value.asn_length, 4)
        # NOTE: The context gives the width a construction takes by default.
        built = BGPv4.from_fields(type=2, message={'path_attributes': WELL_KNOWN, 'nlri': [{'prefix': '192.0.2.0/24'}]},
                                context=BGPContext(four_octet_as=True))
        self.assertEqual(built.data, path(b'\x02\x01\x00\x00\xfd\xe9'))


#: An AS_PATH of 4-octet AS numbers, and an AGGREGATOR of 2-octet and of 4-octet ones.
FOUR = b'\x02\x01\x00\x00\xfd\xe9'
AGGREGATOR_6 = attr(0xc0, 7, b'\xfd\xe9\x0a\x00\x00\x01')
AGGREGATOR_8 = attr(0xc0, 7, b'\x00\x00\xfd\xe9\x0a\x00\x00\x01')


class BGPWidthTests(BGPTestCase):
    """The octets of an AS number, as each value of ``PCAPKIT_MIMIC`` reads them (RFC 6793 section 4)."""

    @staticmethod
    def as_path(layer: 'Any', index: int = 1) -> 'Any':
        """The AS_PATH at ``index`` of ``layer``: its width and each segment's AS numbers, or its raw octets."""
        value = layer.info.message.path_attributes[index].value
        return value if isinstance(value, bytes) else (value.asn_length, [segment.asns for segment in value.segments])

    @staticmethod
    def aggregator(layer: 'Any') -> 'Any':
        """The width of the AGGREGATOR after the well-known attributes of ``layer``, or its raw octets."""
        value = layer.info.message.path_attributes[3].value
        return value if isinstance(value, bytes) else value.asn_length

    def test_wireshark_guesses_them(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        zero = b'\x02\x02\x00\x00\xfd\xe9\x02\x01\xfd\xea'
        off = b'\x02\x01\x00\x01\x02\x03'
        # NOTE: ``heuristic_as2_or_4_from_as_path`` reads the first segment at two octets, then walks
        # every segment at the width it guesses, returning -1 where the walk misses the value's end.
        for label, raw, context, unset, wireshark in (
            # Type 2 at octet 6, after AS numbers none of which is 0: two. Both widths lay it out.
            ('either width', path(EITHER), None, (EITHER, ()), ((2, [(65001, 65002), (65003,)]), ())),
            # AS number 0 at octet 2: four. Unset, the AGGREGATOR of six picks two.
            ('AS number 0', path(zero, AGGREGATOR_6), None,
             ((2, [(0, 65001), (65002,)]), ('[Attribute 2] invalid AS number: 0',)), ((4, [(65001, 0x0201FDEA)]), ())),
            # Type 2 at octet 4: two, whose walk ends at octet 12 of 6, so -1. Unset, only four lays it out.
            ('no width', path(off), None, ((4, [(0x00010203,)]), ()),
             (off, ('[Attribute 2] flagged, as Wireshark reads it',))),
            # The context stands for the ``bgp_asn_len`` preference, whose walk checks no end.
            ('no width, a context of four', path(off), BGPContext(four_octet_as=True),
             ((4, [(0x00010203,)]), ()), ((4, [(0x00010203,)]), ())),
            ('no width, a context of two', path(off), BGPContext(four_octet_as=False),
             (off, (AT_TWO.format(6),)), (off, ())),
            ('either width, a context of four', path(EITHER), BGPContext(four_octet_as=True),
             ((4, [(0xFDE9FDEA, 0x0201FDEB)]), ()), ((4, [(0xFDE9FDEA, 0x0201FDEB)]), ())),
            # Its second segment at two runs to octet 472, past the message, which throws.
            ('4-octet AS numbers, a context of two', path(FOUR, AGGREGATOR_6), BGPContext(four_octet_as=False),
             (FOUR, (AT_TWO.format(6),)), (None, Refused(AT_TWO.format(6)))),
        ):
            for value, (expected, warned) in ((None, unset), ('wireshark', wireshark)):
                with self.subTest(case=label, mimic=value), mimic(value):
                    self.assertOutcome(raw, warned, context)
                    if isinstance(warned, Refused):
                        continue
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        self.assertEqual(self.as_path(BGPv4(raw, context=context)), expected)
        # NOTE: ``dissect_bgp_path_attr`` reads an AGGREGATOR at its length less four, whatever the
        # preference or the AS_PATH, and so a construction builds it.
        for raw, context, expected in ((path(EITHER, AGGREGATOR_8), None, ((2, [(65001, 65002), (65003,)]), 4)),
                                       (path(FOUR, AGGREGATOR_6), BGPContext(four_octet_as=True),
                                        ((4, [(65001,)]), 2))):
            with self.subTest(raw=raw.hex()), mimic('wireshark'):
                layer = self.assertClean(raw, context)
                self.assertEqual((self.as_path(layer), self.aggregator(layer)), expected)

    def test_wireshark_guesses_each_as_path(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        # NOTE: ``dissect_bgp_path_attr`` has the heuristic guess for each AS_PATH, as tshark 5.0.0
        # reads EITHER as AS2 65001 65002 65003 and FOUR as AS4 65001 in either order.
        two, four = (2, [(65001, 65002), (65003,)]), (4, [(65001,)])
        values = {2: {'segments': [{'asns': [65001, 65002]}, {'asns': [65003]}], 'asn_length': 2},
                  4: {'segments': [{'asns': [65001]}], 'asn_length': 4}}
        for (first, second), (one, other) in (((EITHER, FOUR), (two, four)), ((FOUR, EITHER), (four, two))):
            raw = path(first, attr(0x40, 2, second))
            message = {'path_attributes': [WELL_KNOWN[0], {'type': 2, 'value': values[one[0]]}, WELL_KNOWN[2],
                                           {'type': 2, 'value': values[other[0]]}],
                       'nlri': [{'prefix': '192.0.2.0/24'}]}
            with self.subTest(widths=(one[0], other[0])), mimic('wireshark'):
                layer = self.assertClean(raw)
                self.assertEqual((self.as_path(layer), self.as_path(layer, 3)), (one, other))
                built = BGPv4.from_fields(type=2, message=message)
                self.assertEqual((built.data, self.as_path(built), self.as_path(built, 3)), (raw, one, other))
                # NOTE: A context sets one width for all, as the ``bgp_asn_len`` preference does.
                wide = {EITHER: (4, [(0xFDE9FDEA, 0x0201FDEB)]), FOUR: four}
                layer = self.assertClean(raw, BGPContext(four_octet_as=True))
                self.assertEqual((self.as_path(layer), self.as_path(layer, 3)), (wide[first], wide[second]))
                self.assertOutcome(raw, Refused(AT_TWO.format(6)), BGPContext(four_octet_as=False))
            # NOTE: Unset, AS numbers are of one width for an UPDATE, as for a session (RFC 6793 section 4).
            with self.subTest(widths=(one[0], other[0]), mimic=None), mimic(None):
                self.assertRefuses(f'[Attribute 2] AS numbers of {other[0]} octets, not the {one[0]} of the message',
                                   type=2, message=message)

    def test_scapy_takes_two(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGPContext
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        # NOTE: ``use_2_bytes_asn`` has ``ASPathSegmentPacketListField`` read two octets, and a context
        # stands for it; ``BGPPAAggregator`` reads a ``ShortField``, whatever it is.
        four = BGPContext(four_octet_as=True)
        for label, raw, context, as_path, aggregator, warned in (
            ('either width', path(EITHER), None, (2, [(65001, 65002), (65003,)]), None, ()),
            ('4-octet AS numbers', path(FOUR), None, FOUR, None, ()),
            ('4-octet AS numbers, a context of four', path(FOUR), four, (4, [(65001,)]), None, ()),
            ('an aggregator of eight', path(EITHER, AGGREGATOR_8), None, (2, [(65001, 65002), (65003,)]),
             AGGREGATOR_8[3:], ()),
            ('an aggregator of six, a context of four', path(FOUR, AGGREGATOR_6), four, (4, [(65001,)]), 2, ()),
            ('an aggregator of eight, a context of four', path(FOUR, AGGREGATOR_8), four, (4, [(65001,)]),
             AGGREGATOR_8[3:], ()),
        ):
            with self.subTest(case=label), mimic('scapy'):
                self.assertOutcome(raw, warned, context)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    layer = BGPv4(raw, context=context)
                self.assertEqual(self.as_path(layer), as_path)
                if aggregator is not None:
                    self.assertEqual(self.aggregator(layer), aggregator)

    def test_an_empty_as_path(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        # NOTE: An empty AS_PATH, as iBGP sends (RFC 4271 section 5.1.2), holds no AS number, and takes
        # two octets where nothing settles them (RFC 6793 section 4); unset, an AGGREGATOR does.
        for value, aggregated in ((None, 4), ('dpkt', 4), ('wireshark', 2), ('scapy', 2)):
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(self.as_path(self.assertClean(path(b''))), (2, []))
                self.assertEqual(self.as_path(self.assertClean(path(b'', AGGREGATOR_8))), (aggregated, []))
        built = BGPv4.from_fields(type=2, message={'path_attributes': [WELL_KNOWN[0], {'type': 2, 'value': {}},
                                                                     WELL_KNOWN[2]],
                                                 'nlri': [{'prefix': '192.0.2.0/24'}]})
        self.assertEqual((built.data, self.as_path(built)), (path(b''), (2, [])))


class BGPRegistryTests(BGPTestCase):
    """Messages, capabilities and attributes are registered at the class (#2981)."""

    def setUp(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for registry in (BGPv4.__message__, BGPv4.__capability__, BGPv4.__attribute__):
            self.addCleanup(self.restore, registry, dict(registry))

    @staticmethod
    def restore(registry: 'dict[Any, Any]', saved: 'dict[Any, Any]') -> None:
        """Put ``registry`` back as ``saved`` holds it."""
        registry.clear()
        registry.update(saved)

    def test_an_equal_entry_is_a_no_op(self) -> None:
        from pcapkit.const.bgp.capability import Capability
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.bgp.path_attribute import PathAttribute
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        with warnings.catch_warnings():
            warnings.simplefilter('error')
            BGPv4.register_message(MessageType.OPEN, 'open')
            BGPv4.register_capability(Capability.ADD_PATH_Capability, 'add_path')
            BGPv4.register_attribute(PathAttribute.ORIGIN, 'origin')

    def test_a_different_entry_warns_and_overrides(self) -> None:
        from pcapkit.const.bgp.capability import Capability
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.bgp.path_attribute import PathAttribute
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.warnings import RegistryWarning

        for register, code, kind in ((BGPv4.register_message, MessageType.ROUTE_REFRESH, 'message'),
                                     (BGPv4.register_capability, Capability.Route_Refresh_Capability_for_BGP_4,
                                      'capability'),
                                     (BGPv4.register_attribute, PathAttribute.ORIGIN, 'attribute')):
            with self.subTest(kind=kind), self.assertWarnsRegex(RegistryWarning, f'^BGP {kind} .* already registered'):
                register(code, 'unknown')
        # NOTE: What broke the format of the method replaced reads as raw octets now.
        self.assertEqual(self.assertClean(rr(b'\x00', b'\x00\x01\x01\x01')).info.message, b'\x00\x01\x01\x01\x00')
        self.assertEqual(self.assertClean(open_(caps(cap(2, b'\x00')))).info.message.parameters[0].value[0].value,
                         b'\x00')
        self.assertEqual(self.assertClean(update(attr(0x40, 1, b'\x00\x00') + AS_PATH + NEXT_HOP))
                         .info.message.path_attributes[0].value, b'\x00\x00')

    def test_a_pair_of_callables(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.warnings import RegistryWarning

        with self.assertWarnsRegex(RegistryWarning, '^BGP message 4 already registered'):
            BGPv4.register_message(4, (lambda type_, data: {'raw': data}, lambda type_, data: bytes(data['raw'])))
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            BGPv4.register_capability(3, (lambda code, data: {'raw': data}, lambda code, data: bytes(data['raw'])))
            BGPv4.register_attribute(99, (lambda code, data: {'raw': data}, lambda code, data: bytes(data['raw'])))
        self.assertEqual(BGPv4(KEEPALIVE).info.message, {'raw': b''})
        self.assertMakes(KEEPALIVE, message={'raw': b''})
        self.assertMakes(open_(caps(cap(3, b'ab'))), type=1, message=dict(OPEN, parameters=[
            {'type': 2, 'value': [{'code': 3, 'value': {'raw': b'ab'}}]}]))
        self.assertMakes(extra(attr(0xc0, 99, b'ab')), type=2, message={
            'path_attributes': [*WELL_KNOWN, {'type': 99, 'value': {'raw': b'ab'}}],
            'nlri': [{'prefix': '192.0.2.0/24'}]})

    def test_a_name_of_no_methods_is_refused(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        BGPv4.__message__[4] = 'nosuch'
        BGPv4.__capability__[2] = 'nosuch'
        BGPv4.__attribute__[1] = 'nosuch'
        for raw, kind in ((KEEPALIVE, 'message'), (open_(caps(cap(2))), 'capability'), (update(), 'attribute')):
            with self.subTest(kind=kind), self.assertRaises(ProtocolError) as caught:
                BGPv4(raw)
            self.assertEqual(str(caught.exception), f"BGP-4: no {kind} methods named 'nosuch'")

    def test_the_foundation_registrars(self) -> None:
        from pcapkit.const.bgp.capability import Capability
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.bgp.path_attribute import PathAttribute
        from pcapkit.foundation.registry import register_bgp_attribute, register_bgp_capability, register_bgp_message
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import RegistryError

        for register, code, other in ((register_bgp_message, MessageType.KEEPALIVE, PathAttribute.ORIGIN),
                                      (register_bgp_capability, Capability.ADD_PATH_Capability, MessageType.OPEN),
                                      (register_bgp_attribute, PathAttribute.ORIGIN, Capability.ADD_PATH_Capability)):
            with self.subTest(register=register.__name__):
                with self.assertRaises(RegistryError):
                    register(code, 'nosuch')
                with self.assertRaises(RegistryError):
                    register(other, 'unknown')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            register_bgp_message(MessageType.ROUTE_REFRESH, 'unknown')
            register_bgp_capability(Capability.Route_Refresh_Capability_for_BGP_4, 'unknown')
            register_bgp_attribute(PathAttribute.ORIGIN, 'unknown')
        self.assertEqual((BGPv4.__message__[MessageType.ROUTE_REFRESH],
                          BGPv4.__capability__[Capability.Route_Refresh_Capability_for_BGP_4],
                          BGPv4.__attribute__[PathAttribute.ORIGIN]), ('unknown', 'unknown', 'unknown'))


class BGPDispatchTests(BGPTestCase):
    """TCP port 179 dispatches to BGP (RFC 4271 section 8.2.1)."""

    def test_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for segment, chain in ((_segment(KEEPALIVE), 'TCP:BGP-4'), (_segment(open_(), 179, 40000), 'TCP:BGP-4'),
                               (_segment(update() + KEEPALIVE), 'TCP:BGP-4:BGP-4'), (_segment(KEEPALIVE[:5]), 'TCP:Raw')):
            with self.subTest(segment=segment[20:].hex()):
                tcp = TCP(segment)
                self.assertEqual(str(tcp.protochain), chain)
                self.assertEqual(TCP.from_data(tcp.info).data, segment)

    def test_an_extraction_takes_the_context(self) -> None:
        import pcapkit
        from pcapkit.protocols.application.bgp.protocol import BGPContext

        name = _pcap(self, path(EITHER))
        for context, asn_length in ((None, None), (BGPContext(four_octet_as=False), 2),
                                    (BGPContext(four_octet_as=True), 4)):
            with self.subTest(context=context), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extraction = pcapkit.extract(fin=name, store=True, engine='default', verbose=False, context=context)
                self.addCleanup(close_extractor, extraction)
                value = extraction.frame[0]['BGP'].info.message.path_attributes[1].value
                self.assertEqual(getattr(value, 'asn_length', None), asn_length)


class BGPProtocolTests(BGPTestCase):
    """The class's own members, and its package."""

    def test_members(self) -> None:
        from pcapkit.const.bgp.message_type import MessageType
        from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        layer = BGPv4(KEEPALIVE)
        self.assertEqual((layer.name, layer.alias, layer.layer, layer.length, layer.info_name, layer.type, BGPv4.id(),
                          BGPv4.__index__()),
                         ('Border Gateway Protocol 4', 'BGP-4', 'Application', 19, 'bgp', MessageType.KEEPALIVE,
                          ('BGP-4',), 179))
        self.assertEqual(layer.__length_hint__(), 19)
        self.assertIs(BGPv4.index_member(), AppType_TCP.bgp)

    def test_schema(self) -> None:
        from pcapkit.protocols.application.bgpv4.schema import BGPv4 as Schema_BGPv4
        from pcapkit.protocols.application.bgpv4.schema import bgp_message_length

        self.assertEqual(Schema_BGPv4(marker=MARKER, length=19, type=4, message=b'', payload=KEEPALIVE).pack(),
                         KEEPALIVE + KEEPALIVE)
        self.assertEqual([bgp_message_length({'length': length}) for length in (18, 19, 23)], [0, 0, 4])

    def test_package_exports(self) -> None:
        import pcapkit.protocols.application.bgp as family
        import pcapkit.protocols.application.bgpv4 as package
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.application.bgpv4 import data, schema

        self.assertEqual(family.__all__, ['BGP'])
        self.assertIs(family.BGP, BGP)
        self.assertEqual(package.__all__, ['BGPv4'])
        self.assertIs(package.Schema_BGPv4, schema.BGPv4)
        for name in data.__all__:
            with self.subTest(name=name):
                self.assertIs(getattr(package, f'Data_{name}'), getattr(data, name))


#: The cases where the mimic departs from Scapy 2.8.0, as the Mimic Mode table
#: has it: Scapy reads on past what pcapkit refuses, as no layout is known past
#: it, and fails on an OPEN of the extended format and no parameters, and on a
#: value of a format pcapkit does not decode where its class reads past it.
DEPARTURES = frozenset({
    'length 18', 'length past the wire', 'version 3', 'optional parameters past', 'parameter past',
    'path attributes past', 'attribute past', 'extended open, no parameters', 'orf capability of 1',
    'orf capability past', 'attribute 25 of 3',
})


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself fails on a message exactly where the mimic refuses it, but where it departs, and
    flags none, as the mimic warns of none."""

    def setUp(self) -> None:
        logger = logging.getLogger('scapy')
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.ERROR)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.contrib import bgp  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def fails(raw: bytes) -> bool:
        """Whether Scapy keeps the first message of a segment to port 179 as ``Raw``, past its header or whole."""
        from scapy.layers.inet import TCP

        layer = TCP(_segment(raw)).payload
        names = []
        while type(layer).__name__ != 'NoPayload':
            names.append(type(layer).__name__)
            layer = layer.payload
        return names[:1] == ['Raw'] or (names[:2] == ['BGPHeader', 'Raw'] and raw[18] in (1, 2, 3, 5))

    def test_it_fails_where_the_mimic_refuses(self) -> None:
        for label, raw, _, _, scapy in CASES:
            with self.subTest(case=label):
                self.assertEqual(self.fails(raw), isinstance(scapy, Refused) != (label in DEPARTURES))

    def test_it_flags_nothing_the_mimic_reads(self) -> None:
        # NOTE: Scapy flags a value by the warning it logs (rfc-conformance.rst), and logs none on
        # these, so each the mimic does not refuse reads silently under scapy (#2981).
        from scapy.layers.inet import TCP

        for label, raw, _, _, scapy in CASES:
            with self.subTest(case=label):
                with assert_no_logs(self, 'scapy', logging.WARNING):
                    TCP(_segment(raw))
                self.assertTrue(isinstance(scapy, Refused) or not scapy)
