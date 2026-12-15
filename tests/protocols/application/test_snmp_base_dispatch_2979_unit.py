# -*- coding: utf-8 -*-
"""The SNMP family base dispatches on both paths. C.f. #2979, #3688.

A versioned family's base never yields an instance of itself: parsing octets
through :class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, constructing it
from fields, and its ``from_data`` all give the member the version names. The
``version`` field names it from fields, and is the only thing that does; octets name
it in the ``version`` opening every message (RFC 1157, section 4; RFC 1901, section
3; RFC 3412, section 6). ``0`` is ``SNMPv1``, ``1`` ``SNMPv2c`` and ``3`` ``SNMPv3``;
SNMPv2u's ``2`` has no member.

The checks are :mod:`tests.protocols._versioned_base`'s; this module holds the
family's tables. Every case builds its own octets in memory and reads no capture.
Reading the version needs ``pycrate``, so the module is skipped without it.

"""

import importlib.util
import unittest

from tests.protocols._versioned_base import FromDataByVersion, OctetsCarryTheVersion

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the short form (ITU-T X.690, section 8.1.3.4)."""
    body = b''.join(contents)
    return bytes((tag, len(body))) + body


def message(version: 'int', pdu: 'bytes') -> 'bytes':
    """A message of ``version`` and community ``public`` carrying ``pdu``."""
    return ber(0x30, ber(0x02, bytes((version,))), ber(0x04, b'public'), pdu)


#: sysDescr.0 (RFC 1213), as OID contents.
SYS_DESCR = bytes.fromhex('2b06010201010100')
#: A GetRequest-PDU for sysDescr.0 (RFC 1157, section 4.1.2).
GET_PDU = ber(0xA0, ber(0x02, b'\x01'), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
              ber(0x30, ber(0x30, ber(0x06, SYS_DESCR), ber(0x05))))
#: A Trap-PDU of coldStart from 192.0.2.1, enterprise net-snmp (RFC 1157, section 4.1.6).
TRAP_PDU = ber(0xA4, ber(0x06, bytes.fromhex('2b06010401bf08')), ber(0x40, bytes.fromhex('c0000201')),
               ber(0x02, b'\x00'), ber(0x02, b'\x00'), ber(0x43, b'\x00'), ber(0x30))


def message_v3(pdu: 'bytes') -> 'bytes':
    """An SNMPv3 message of msgID 1, msgMaxSize 484 and an empty USM, its ScopedPDU
    carrying ``pdu`` and the reportableFlag set (RFC 3412, section 6; RFC 3414, section 2.4)."""
    header = ber(0x30, ber(0x02, b'\x01'), ber(0x02, b'\x01\xe4'), ber(0x04, b'\x04'), ber(0x02, b'\x03'))
    usm = ber(0x30, ber(0x04), ber(0x02, b'\x00'), ber(0x02, b'\x00'), ber(0x04), ber(0x04), ber(0x04))
    return ber(0x30, ber(0x02, b'\x03'), header, ber(0x04, usm), ber(0x30, ber(0x04), ber(0x04), pdu))


@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class SNMPBaseDispatchTests(OctetsCarryTheVersion, FromDataByVersion, unittest.TestCase):
    """``SNMP(...)`` and ``SNMP.from_data`` give the member, never the base."""

    BASE = 'pcapkit.protocols.application.snmp.protocol:SNMP'
    MEMBERS = {0: 'pcapkit.protocols.application.snmpv1.protocol:SNMPv1',
               1: 'pcapkit.protocols.application.snmpv2c.protocol:SNMPv2c',
               3: 'pcapkit.protocols.application.snmpv3.protocol:SNMPv3'}
    OCTETS = {
        'GetRequest-PDU': (message(0, GET_PDU), 0),
        'Trap-PDU': (message(0, TRAP_PDU), 0),
        'SNMPv2c GetRequest-PDU': (message(1, GET_PDU), 1),
        'SNMPv3 GetRequest-PDU': (message_v3(GET_PDU), 3),
    }
    BAD_VERSIONS = (2, 4, -1, True, '0', 0.0)
    CUSTOM = (0, 'pcapkit.protocols.application.snmpv1.schema:SNMPv1',
              'pcapkit.protocols.application.snmpv1.data:SNMPv1', {'type': 0})
    VERSION_IS_A_FIELD = True
    NO_MEMBER = {version: message(version, GET_PDU) for version in (2, 4)}
    SHORT = (ber(0x30, ber(0x04, b'public')),
             'no version: the message does not open with a SEQUENCE whose first component is an INTEGER')
    CROSSED = {
        'SNMPv2c as 0': (message(1, GET_PDU), 0, '^SNMPv1: invalid version: 1$'),
        'SNMPv1 as 1': (message(0, GET_PDU), 1, '^SNMPv2c: invalid version: 0$'),
        'SNMPv2c as 3': (message(1, GET_PDU), 3, '^SNMPv3: malformed message: '),
    }

    def fields(self, version: 'int') -> 'dict[str, object]':
        """A GetRequest-PDU with no variable bindings."""
        return {'type': 0}

    def cases_from_fields(self) -> 'dict[str, tuple[dict[str, object], int, object]]':
        return {
            'GetRequest-PDU': ({'type': 0, 'community': b'public', 'request_id': 1,
                                'variable_bindings': [((1, 3, 6, 1, 2, 1, 1, 1, 0), ('empty', None))]},
                               0, message(0, GET_PDU)),
            'SNMPv2c GetRequest-PDU': ({'type': 0, 'community': b'public', 'request_id': 1,
                                        'variable_bindings': [((1, 3, 6, 1, 2, 1, 1, 1, 0), ('unSpecified', None))]},
                                       1, message(1, GET_PDU)),
            'SNMPv3 GetRequest-PDU': ({'type': 0, 'msg_id': 1, 'request_id': 1,
                                       'variable_bindings': [((1, 3, 6, 1, 2, 1, 1, 1, 0), ('unSpecified', None))]},
                                      3, message_v3(GET_PDU)),
            'Trap-PDU': ({'type': 4, 'community': 'public', 'enterprise': (1, 3, 6, 1, 4, 1, 8072),
                          'agent_addr': '192.0.2.1'}, 0, message(0, TRAP_PDU)),
        }

    def versionless_fields(self) -> 'dict[str, dict[str, object]]':
        """Even fields only a Trap-PDU takes."""
        return {'no fields': {}, 'GetRequest-PDU': {'type': 0},
                'enterprise': {'type': 4, 'enterprise': (1, 3)}}


if __name__ == '__main__':
    unittest.main()
