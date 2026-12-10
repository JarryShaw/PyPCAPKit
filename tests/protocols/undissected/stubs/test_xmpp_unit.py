# -*- coding: utf-8 -*-
"""What XMPP's ports reach while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/xmpp.py` holds the place of XMPP,
which #3020 dissects over TCP ports 5222 and 5269.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: The initial stream headers of a client and of a server (RFC 6120, section 4.7).
CLIENT = (b"<?xml version='1.0'?><stream:stream to='im.example.com' version='1.0' xml:lang='en' "
          b"xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>")
SERVER = (b"<?xml version='1.0'?><stream:stream from='example.net' to='im.example.com' version='1.0' "
          b"xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams'>")


class XMPPStubTests(_ledger.StubLedger):
    """XMPP, at TCP ports 5222 and 5269."""

    STUB = 'pcapkit/protocols/application/NotImplemented/xmpp.py'
    PROBES = (
        _ledger.tcp(5222, CLIENT),
        _ledger.tcp(5269, SERVER),
    )
