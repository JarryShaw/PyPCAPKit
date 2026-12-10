# -*- coding: utf-8 -*-
"""What NNTP's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/nntp.py` holds the place of NNTP,
which #2980 dissects over TCP port 119.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: A CAPABILITIES command (RFC 3977, section 5.2).
CAPABILITIES = b'CAPABILITIES\r\n'


class NNTPStubTests(_ledger.StubLedger):
    """NNTP, at TCP port 119."""

    STUB = 'pcapkit/protocols/application/NotImplemented/nntp.py'
    PROBES = (
        _ledger.tcp(119, CAPABILITIES),
    )
