# -*- coding: utf-8 -*-
"""What SNMP's ports reach while it is not dissected (#3008).

:file:`pcapkit/protocols/application/NotImplemented/snmp.py` holds the place of SNMP,
which #2979 dissects over UDP ports 161 and 162.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the short form (ITU-T X.690, section 8.1.3.4)."""
    body = b''.join(contents)
    return bytes((tag, len(body))) + body


def message(pdu: 'bytes') -> 'bytes':
    """An SNMPv2c message of community ``public`` carrying ``pdu`` (RFC 1901, section 3)."""
    return ber(0x30, ber(0x02, b'\x01'), ber(0x04, b'public'), pdu)


#: sysDescr.0, sysUpTime.0, snmpTrapOID.0 and coldStart, as OID contents (RFC 3418).
SYS_DESCR = bytes.fromhex('2b06010201010100')
SYS_UP_TIME = bytes.fromhex('2b06010201010300')
SNMP_TRAP_OID = bytes.fromhex('2b06010603010104' '0100')
COLD_START = bytes.fromhex('2b06010603010105' '01')

#: A GetRequest for sysDescr.0 (RFC 3416, section 4.2.1).
GET = message(ber(0xA0, ber(0x02, b'\x01'), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                  ber(0x30, ber(0x30, ber(0x06, SYS_DESCR), ber(0x05)))))
#: An SNMPv2-Trap of coldStart, its first two bindings the ones section 4.2.6 requires.
TRAP = message(ber(0xA7, ber(0x02, b'\x02'), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                   ber(0x30, ber(0x30, ber(0x06, SYS_UP_TIME), ber(0x43, b'\x00')),
                       ber(0x30, ber(0x06, SNMP_TRAP_OID), ber(0x06, COLD_START)))))


class SNMPStubTests(_ledger.StubLedger):
    """SNMP, at UDP ports 161 and 162."""

    STUB = 'pcapkit/protocols/application/NotImplemented/snmp.py'
    PROBES = (
        _ledger.udp(161, GET),
        _ledger.udp(162, TRAP),
    )
