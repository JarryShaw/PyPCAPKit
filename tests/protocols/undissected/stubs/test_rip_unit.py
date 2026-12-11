# -*- coding: utf-8 -*-
"""What RIP's ports reach while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/rip.py` holds the place of RIPv1,
RIPv2 and RIPng, which #2982 dissects over UDP ports 520 and 521.

"""
from __future__ import annotations

import struct

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: A RIPv2 Request for the whole table: one entry of address family 0 and metric 16
#: (RFC 2453, section 3.9.1).
RIPV2 = bytes((1, 2, 0, 0)) + struct.pack('!HH12sI', 0, 0, bytes(12), 16)
#: A RIPng Request for the whole table: one entry of prefix ``::/0`` and metric 16
#: (RFC 2080, section 2.4.1).
RIPNG = bytes((1, 1, 0, 0)) + struct.pack('!16sHBB', bytes(16), 0, 0, 16)


class RIPStubTests(_ledger.StubLedger):
    """RIP, at UDP port 520, and RIPng, at UDP port 521 over IPv6."""

    STUB = 'pcapkit/protocols/application/NotImplemented/rip.py'
    PROBES = (
        _ledger.udp(520, RIPV2),
        _ledger.udp(521, RIPNG, v6=True),
    )
