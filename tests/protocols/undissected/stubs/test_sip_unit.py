# -*- coding: utf-8 -*-
"""What SIP's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/sip.py` holds the place of SIP,
which #2998 dissects over UDP and TCP port 5060.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'


def options(transport: 'str') -> 'bytes':
    """An OPTIONS request sent over ``transport`` (RFC 3261, sections 8.1.1 and 11.1)."""
    return (f'OPTIONS sip:bob@example.com SIP/2.0\r\n'
            f'Via: SIP/2.0/{transport} pc33.example.com;branch=z9hG4bK776asdhds\r\n'
            f'Max-Forwards: 70\r\n'
            f'To: <sip:bob@example.com>\r\n'
            f'From: Alice <sip:alice@example.com>;tag=1928301774\r\n'
            f'Call-ID: a84b4c76e66710@pc33.example.com\r\n'
            f'CSeq: 63104 OPTIONS\r\n'
            f'Contact: <sip:alice@pc33.example.com>\r\n'
            f'Accept: application/sdp\r\n'
            f'Content-Length: 0\r\n'
            f'\r\n').encode('ascii')


class SIPStubTests(_ledger.StubLedger):
    """SIP, at UDP and TCP port 5060."""

    STUB = 'pcapkit/protocols/application/NotImplemented/sip.py'
    PROBES = (
        _ledger.udp(5060, options('UDP')),
        _ledger.tcp(5060, options('TCP')),
    )
