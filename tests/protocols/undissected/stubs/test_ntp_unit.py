# -*- coding: utf-8 -*-
"""What NTP's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/ntp.py` holds the place of NTP,
which #2968 dissects over UDP port 123.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: A version 4 client request: mode 3, a poll of 64 seconds, a precision of 2**-20
#: seconds and only the Transmit Timestamp set (RFC 5905, sections 7.3 and 8).
REQUEST = bytes.fromhex('230006ec') + bytes(36) + bytes.fromhex('e7a1b2c3' '00000000')


class NTPStubTests(_ledger.StubLedger):
    """NTP, at UDP port 123."""

    STUB = 'pcapkit/protocols/application/NotImplemented/ntp.py'
    PROBES = (
        _ledger.udp(123, REQUEST),
    )
