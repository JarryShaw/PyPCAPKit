# -*- coding: utf-8 -*-
"""What ONC RPC's ports reach while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/onc_rpc.py` holds the place of
ONC RPC, which #2992 dissects over TCP and UDP ports 111 and 2049.

"""
from __future__ import annotations

import struct

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'


def call(program: 'int', version: 'int') -> 'bytes':
    """A CALL of ``program``'s NULL procedure, with AUTH_NONE credentials (RFC 5531, sections 8.1 and 9)."""
    return struct.pack('!6I', 0x00A1B2C3, 0, 2, program, version, 0) + bytes(16)


def record(message: 'bytes') -> 'bytes':
    """``message`` as the last and only fragment of a record, as on TCP (RFC 5531, section 11)."""
    return struct.pack('!I', 0x80000000 | len(message)) + message


#: rpcbind version 4 (RFC 1833, section 2.2), and NFS version 3 (RFC 1813, section 3.3.0).
RPCBIND = call(100000, 4)
NFS = call(100003, 3)


class ONCRPCStubTests(_ledger.StubLedger):
    """ONC RPC, at TCP and UDP ports 111 and 2049."""

    STUB = 'pcapkit/protocols/application/NotImplemented/onc_rpc.py'
    PROBES = (
        _ledger.udp(111, RPCBIND),
        _ledger.tcp(111, record(RPCBIND)),
        _ledger.udp(2049, NFS),
        _ledger.tcp(2049, record(NFS)),
    )
