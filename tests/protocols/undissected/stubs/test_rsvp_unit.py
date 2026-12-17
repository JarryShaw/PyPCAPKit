# -*- coding: utf-8 -*-
"""What RSVP's protocol number reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/transport/NotImplemented/rsvp.py` holds the place of RSVP,
which #2985 dissects at IP protocol 46.

"""
from __future__ import annotations

import ipaddress
import struct

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'


def checksum(data: 'bytes') -> 'int':
    """The one's complement of the one's complement sum of ``data``'s 16-bit words."""
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def rsvp_object(class_num: 'int', c_type: 'int', body: 'bytes') -> 'bytes':
    """An object of ``class_num`` and ``c_type`` (RFC 2205, section 3.1.2)."""
    return struct.pack('!HBB', 4 + len(body), class_num, c_type) + body


def rsvp_message(msg_type: 'int', *objects: 'bytes') -> 'bytes':
    """A version 1 message of ``objects``, its checksum set (RFC 2205, section 3.1.1)."""
    body = b''.join(objects)
    head = struct.pack('!BBHBBH', 0x10, msg_type, 0, 64, 0, 8 + len(body))
    return head[:2] + struct.pack('!H', checksum(head + body)) + head[4:] + body


#: A PathTear of an IPv4/UDP session, from its previous hop (RFC 2205, section 3.1.5,
#: and appendix A.1 and A.2).
PATH_TEAR = rsvp_message(
    5,
    rsvp_object(1, 1, ipaddress.IPv4Address('198.51.100.1').packed + struct.pack('!BBH', 17, 0, 5004)),
    rsvp_object(3, 1, ipaddress.IPv4Address('192.0.2.1').packed + struct.pack('!I', 0)),
)


class RSVPStubTests(_ledger.StubLedger):
    """RSVP, at IP protocol 46."""

    STUB = 'pcapkit/protocols/transport/NotImplemented/rsvp.py'
    PROBES = (
        _ledger.ipv4(46, PATH_TEAR),
    )
