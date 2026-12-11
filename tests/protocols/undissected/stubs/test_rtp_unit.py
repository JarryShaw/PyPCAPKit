# -*- coding: utf-8 -*-
"""What RTP's and RTCP's ports reach while they are not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/rtp.py` holds the place of RTP and
RTCP, which #2995 dissects over UDP and TCP ports 5004 and 5005.

"""
from __future__ import annotations

import struct

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'


def framed(packet: 'bytes') -> 'bytes':
    """``packet`` behind its 16-bit length, as on TCP (RFC 4571, section 2)."""
    return struct.pack('!H', len(packet)) + packet


#: An RTP packet of 20 ms of PCMU silence (RFC 3550, section 5.1; RFC 3551, section 4.5.14).
RTP = bytes.fromhex('8000' '0001' '000000a0' '00a1b2c3') + b'\xff' * 160
#: An RTCP receiver report with no report blocks (RFC 3550, section 6.4.2).
RTCP = bytes.fromhex('80c9' '0001' '00a1b2c3')


class RTPStubTests(_ledger.StubLedger):
    """RTP, at UDP and TCP port 5004, and RTCP, at UDP and TCP port 5005."""

    STUB = 'pcapkit/protocols/application/NotImplemented/rtp.py'
    PROBES = (
        _ledger.udp(5004, RTP),
        _ledger.udp(5005, RTCP),
        _ledger.tcp(5004, framed(RTP)),
        _ledger.tcp(5005, framed(RTCP)),
    )
