# -*- coding: utf-8 -*-
"""What FDDI's LinkType reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/link/NotImplemented/fddi.py` holds the place of FDDI, which
#3005 dissects at LinkType 10, in PCAP and PCAP-NG files alike.

"""
from __future__ import annotations

import ipaddress
import struct

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

SENDER = bytes.fromhex('001122334455')

#: An ARP request, which FDDI carries with Ethernet's hardware type (RFC 826; RFC 1390,
#: section 3).
ARP = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, SENDER, ipaddress.IPv4Address('192.0.2.1').packed,
                  bytes(6), ipaddress.IPv4Address('192.0.2.2').packed)
#: An asynchronous LLC frame of priority 0 broadcasting it, behind an 802.2 SNAP header
#: (RFC 1390, section 3).
FRAME = bytes((0x50,)) + b'\xff' * 6 + SENDER + bytes.fromhex('aaaa03' '000000' '0806') + ARP


class FDDIStubTests(_ledger.StubLedger):
    """FDDI, at LinkType 10."""

    STUB = 'pcapkit/protocols/link/NotImplemented/fddi.py'
    PROBES = (
        _ledger.linktype(10, FRAME),
        _ledger.linktype(10, FRAME, '.pcapng'),
    )
