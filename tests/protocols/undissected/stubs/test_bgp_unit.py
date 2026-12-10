# -*- coding: utf-8 -*-
"""What BGP-4's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/bgp.py` holds the place of BGP-4,
which #2981 dissects over TCP port 179.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: A KEEPALIVE: the all-ones marker, a length of 19 and type 4 (RFC 4271, section 4.4).
KEEPALIVE = b'\xff' * 16 + b'\x00\x13\x04'


class BGPStubTests(_ledger.StubLedger):
    """BGP-4, at TCP port 179."""

    STUB = 'pcapkit/protocols/application/NotImplemented/bgp.py'
    PROBES = (
        _ledger.tcp(179, KEEPALIVE),
    )
