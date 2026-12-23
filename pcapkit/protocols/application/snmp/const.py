# -*- coding: utf-8 -*-
"""constants for the protocol operations SNMPv2c and SNMPv3 share

The PDUs of :rfc:`3416` and the serialisation of :rfc:`3417`, which both members
read.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'SNMP_INT32_MIN', 'SNMP_INT32_MAX', 'SNMP_UINT32_MAX', 'SNMP_UINT64_MAX', 'SNMP_MAX_BINDINGS',
    'SNMP_STRING_MAX', 'SNMP_ADDRESS_LENGTH', 'SNMP_OID_ARCS', 'SNMP_SIMPLE_SYNTAX', 'SNMP_NULL_SYNTAX',
    'SNMP_VALUE_TYPES', 'SNMP_PDU_FIELDS', 'SNMP_BULK_FIELDS', 'SNMP_MIMIC', 'SNMP_MIMIC_INT64',
]

#: The bounds of an Integer32, and so of a request-id, ``-2147483648..2147483647``
#: (:rfc:`3416#section-3`, with its verified erratum 2757).
SNMP_INT32_MIN = -0x8000_0000
#: See :data:`SNMP_INT32_MIN`.
SNMP_INT32_MAX = 0x7FFF_FFFF
#: The largest Counter32, Gauge32, Unsigned32 and TimeTicks, whose range is
#: ``0..4294967295``, and the largest sub-identifier of an OBJECT IDENTIFIER
#: (:rfc:`3416#section-3`, :rfc:`3416#section-4.1`).
SNMP_UINT32_MAX = 0xFFFF_FFFF
#: The largest Counter64 (:rfc:`3416#section-3`).
SNMP_UINT64_MAX = 0xFFFF_FFFF_FFFF_FFFF
#: ``max-bindings``, the bound of an error-index, non-repeaters and max-repetitions
#: (:rfc:`3416#section-3`).
SNMP_MAX_BINDINGS = 2147483647
#: The largest string-value, in octets (:rfc:`3416#section-3`).
SNMP_STRING_MAX = 65535
#: The octets of an IpAddress (:rfc:`3416#section-3`).
SNMP_ADDRESS_LENGTH = 4
#: The most sub-identifiers an OBJECT IDENTIFIER holds (:rfc:`3416#section-4.1`).
SNMP_OID_ARCS = 128
#: The alternatives of ``SimpleSyntax``; the other values of ``ObjectSyntax`` are
#: ``ApplicationSyntax``'s (:rfc:`3416#section-3`).
SNMP_SIMPLE_SYNTAX = frozenset({'integer-value', 'string-value', 'objectID-value'})
#: The alternatives of a variable binding's value that are a NULL, ``unSpecified``
#: and the exceptions (:rfc:`3416#section-3`).
SNMP_NULL_SYNTAX = frozenset({'unSpecified', 'noSuchObject', 'noSuchInstance', 'endOfMibView'})
#: The type each alternative of a variable binding's value holds, by its name
#: (:rfc:`3416#section-3`).
SNMP_VALUE_TYPES = {
    'integer-value': 'Integer32',
    'string-value': 'OCTET STRING',
    'objectID-value': 'OBJECT IDENTIFIER',
    'ipAddress-value': 'IpAddress',
    'counter-value': 'Counter32',
    'timeticks-value': 'TimeTicks',
    'arbitrary-value': 'Opaque',
    'big-counter-value': 'Counter64',
    'unsigned-integer-value': 'Unsigned32',
    'unSpecified': 'NULL',
    'noSuchObject': 'NULL',
    'noSuchInstance': 'NULL',
    'endOfMibView': 'NULL',
}
#: The keywords the members' ``make()`` takes for a PDU, after the fields of ``PDU``
#: (:rfc:`3416#section-3`).
SNMP_PDU_FIELDS = frozenset({'request_id', 'error_status', 'error_index'})
#: The keywords they take for a GetBulkRequest-PDU, after the fields of ``BulkPDU``.
SNMP_BULK_FIELDS = frozenset({'request_id', 'non_repeaters', 'max_repetitions'})

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a PDU
#: breaking the rule a site names; an engine left out is as unset there, as the
#: SNMPv2c page's Mimic Mode table says. SNMPv3 drops Scapy's, which has no SNMPv3
#: dissector.
SNMP_MIMIC = {
    'definite': {'scapy': 'refuse'},
    'primitive': {'scapy': 'refuse'},
    'integer': {'wireshark': 'accept', 'scapy': 'accept'},
    'integer_long': {'scapy': 'accept'},
    'bound': {'scapy': 'accept'},
    'integer32': {'scapy': 'accept'},
    'range': {'wireshark': 'accept', 'scapy': 'accept'},
    'range_long': {'scapy': 'accept'},
    'string': {'wireshark': 'accept', 'scapy': 'accept'},
    'address': {'wireshark': 'accept', 'scapy': 'refuse'},
    'oid': {'wireshark': 'accept', 'scapy': 'accept'},
    'oid_name': {'scapy': 'accept'},
}  # type: dict[str, dict[str, Verdict]]
#: The octets of a 64-bit integer, which Wireshark reads an INTEGER into, an
#: unsigned one with a ninth, leading zero; the ``_long`` sites of
#: :data:`SNMP_MIMIC` are those past it.
SNMP_MIMIC_INT64 = 8
