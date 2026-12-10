# -*- coding: utf-8 -*-
"""What LDAP's port reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/ldap.py` holds the place of LDAP,
which #2988 dissects over TCP and UDP port 389.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the short form (ITU-T X.690, section 8.1.3.4)."""
    body = b''.join(contents)
    return bytes((tag, len(body))) + body


#: A SearchRequest for the root DSE's object classes (RFC 4511, section 4.5.1).
SEARCH = ber(0x30,                              # LDAPMessage
             ber(0x02, b'\x01'),                 # messageID
             ber(0x63,                           # [APPLICATION 3] SearchRequest
                 ber(0x04),                      # baseObject: the root DSE
                 ber(0x0A, b'\x00'),             # scope: baseObject
                 ber(0x0A, b'\x00'),             # derefAliases: neverDerefAliases
                 ber(0x02, b'\x00'),             # sizeLimit
                 ber(0x02, b'\x00'),             # timeLimit
                 ber(0x01, b'\x00'),             # typesOnly: FALSE
                 ber(0x87, b'objectClass'),      # filter: present
                 ber(0x30)))                     # attributes: none


class LDAPStubTests(_ledger.StubLedger):
    """LDAP, at TCP and UDP port 389."""

    STUB = 'pcapkit/protocols/application/NotImplemented/ldap.py'
    PROBES = (
        _ledger.tcp(389, SEARCH),
        _ledger.udp(389, SEARCH),
    )
