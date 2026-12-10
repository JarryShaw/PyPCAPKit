# -*- coding: utf-8 -*-
"""What EAPOL's EtherType reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/link/NotImplemented/eapol.py` holds the place of EAPOL and
EAP, which #2974 dissects at EtherType 0x888E.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: An EAPOL-Start of protocol version 2, with an empty body (IEEE Std 802.1X-2020,
#: section 11.3).
START = bytes((2, 1, 0, 0))


class EAPOLStubTests(_ledger.StubLedger):
    """EAPOL, at EtherType 0x888E."""

    STUB = 'pcapkit/protocols/link/NotImplemented/eapol.py'
    PROBES = (
        _ledger.ethertype(0x888E, START),
    )
