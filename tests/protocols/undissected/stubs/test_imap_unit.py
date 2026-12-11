# -*- coding: utf-8 -*-
"""What IMAP's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/imap.py` holds the place of IMAP,
which #2972 dissects over TCP port 143.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: A tagged CAPABILITY command (RFC 9051, section 6.1.1).
CAPABILITY = b'a001 CAPABILITY\r\n'


class IMAPStubTests(_ledger.StubLedger):
    """IMAP, at TCP port 143."""

    STUB = 'pcapkit/protocols/application/NotImplemented/imap.py'
    PROBES = (
        _ledger.tcp(143, CAPABILITY),
    )
