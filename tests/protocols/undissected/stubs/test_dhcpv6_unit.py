# -*- coding: utf-8 -*-
"""What DHCPv6's ports reach while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/dhcpv6.py` holds the place of
DHCPv6, which #2973 dissects over UDP ports 546 and 547.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: Client Identifier and Server Identifier options, each a DUID-LL of an Ethernet
#: address (RFC 8415, sections 11.4, 21.2 and 21.3).
CLIENT_ID = bytes.fromhex('0001000a' '00030001' '001122334455')
SERVER_ID = bytes.fromhex('0002000a' '00030001' '66778899aabb')

#: A Solicit, to the servers' port, with an Elapsed Time of zero (sections 16.2 and 21.9).
SOLICIT = bytes.fromhex('01' '00a1b2') + CLIENT_ID + bytes.fromhex('00080002' '0000')
#: An Advertise, to the clients' port (section 16.3).
ADVERTISE = bytes.fromhex('02' '00a1b2') + CLIENT_ID + SERVER_ID


class DHCPv6StubTests(_ledger.StubLedger):
    """DHCPv6, at UDP ports 546 and 547."""

    STUB = 'pcapkit/protocols/application/NotImplemented/dhcpv6.py'
    PROBES = (
        _ledger.udp(547, SOLICIT, v6=True),
        _ledger.udp(546, ADVERTISE, v6=True),
    )
