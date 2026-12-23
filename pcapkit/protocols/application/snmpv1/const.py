# -*- coding: utf-8 -*-
"""constants for SNMPv1

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'SNMPV1_VERSION', 'SNMPV1_UINT32_MAX', 'SNMPV1_ADDRESS_LENGTH', 'SNMPV1_SIMPLE_SYNTAX',
    'SNMPV1_SYNTAX_TYPES', 'SNMPV1_PDU_FIELDS', 'SNMPV1_TRAP_FIELDS', 'SNMPV1_MIMIC', 'SNMPV1_MIMIC_INT64',
]

#: The ``version`` of an SNMPv1 message, ``version-1`` (:rfc:`1157#section-4`).
SNMPV1_VERSION = 0
#: The largest Counter, Gauge and TimeTicks, whose range is ``0..4294967295``
#: (:rfc:`1155#section-3.2.3.3`, :rfc:`1155#section-3.2.3.4` and :rfc:`1155#section-6`).
SNMPV1_UINT32_MAX = 0xFFFF_FFFF
#: The octets of an IpAddress (:rfc:`1155#section-3.2.3.2`).
SNMPV1_ADDRESS_LENGTH = 4
#: The alternatives of ``SimpleSyntax``; the others are ``ApplicationSyntax``'s
#: (:rfc:`1155#section-6`).
SNMPV1_SIMPLE_SYNTAX = frozenset({'number', 'string', 'object', 'empty'})
#: The type each ``ObjectSyntax`` alternative holds, by its name
#: (:rfc:`1155#section-6`).
SNMPV1_SYNTAX_TYPES = {
    'number': 'INTEGER',
    'string': 'OCTET STRING',
    'object': 'OBJECT IDENTIFIER',
    'empty': 'NULL',
    'address': 'IpAddress',
    'counter': 'Counter',
    'gauge': 'Gauge',
    'ticks': 'TimeTicks',
    'arbitrary': 'Opaque',
}
#: The keywords :meth:`SNMPv1.make <pcapkit.protocols.application.snmpv1.protocol.SNMPv1.make>`
#: takes for a PDU other than a Trap-PDU, after the fields of ``PDU``
#: (:rfc:`1157#section-4.1.1`).
SNMPV1_PDU_FIELDS = frozenset({'request_id', 'error_status', 'error_index'})
#: The keywords it takes for a Trap-PDU, after the fields of ``Trap-PDU``
#: (:rfc:`1157#section-4.1.6`).
SNMPV1_TRAP_FIELDS = frozenset({'enterprise', 'agent_addr', 'generic_trap', 'specific_trap', 'time_stamp'})

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a value
#: breaking the rule a site names; an engine left out is as unset there, as the
#: SNMPv1 page's Mimic Mode table says.
SNMPV1_MIMIC = {
    'definite': {'scapy': 'refuse'},
    'primitive': {'scapy': 'refuse'},
    'zero': {'wireshark': 'accept', 'scapy': 'accept'},
    'range': {'wireshark': 'accept', 'scapy': 'accept'},
    'range_long': {'scapy': 'accept'},
    'range_ts': {'wireshark': 'accept', 'scapy': 'accept'},
    'range_ts_sign': {'scapy': 'accept'},
    'address': {'scapy': 'refuse'},
}  # type: dict[str, dict[str, Verdict]]
#: The octets of a 64-bit integer, which Wireshark reads a Counter, Gauge or
#: TimeTicks into, an unsigned one with a ninth, leading zero; the ``range`` sites
#: of :data:`SNMPV1_MIMIC` turn on it.
SNMPV1_MIMIC_INT64 = 8
