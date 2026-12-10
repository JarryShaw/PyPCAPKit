# -*- coding: utf-8 -*-
"""What Telnet's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/telnet.py` holds the place of
Telnet, which #3004 dissects over TCP port 23.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: IAC DO SUPPRESS-GO-AHEAD and IAC WILL TERMINAL-TYPE (RFC 854, RFC 858 and RFC 1091).
NEGOTIATION = bytes((255, 253, 3, 255, 251, 24))


class TelnetStubTests(_ledger.StubLedger):
    """Telnet, at TCP port 23."""

    STUB = 'pcapkit/protocols/application/NotImplemented/telnet.py'
    PROBES = (
        _ledger.tcp(23, NEGOTIATION),
    )
