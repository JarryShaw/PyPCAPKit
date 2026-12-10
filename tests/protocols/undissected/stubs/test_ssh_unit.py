# -*- coding: utf-8 -*-
"""What SSH's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/ssh.py` holds the place of SSH,
which #2967 dissects over TCP port 22.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: A protocol version exchange (RFC 4253, section 4.2).
VERSION = b'SSH-2.0-pcapkit\r\n'


class SSHStubTests(_ledger.StubLedger):
    """SSH, at TCP port 22."""

    STUB = 'pcapkit/protocols/application/NotImplemented/ssh.py'
    PROBES = (
        _ledger.tcp(22, VERSION),
    )
