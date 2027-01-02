# -*- coding: utf-8 -*-
"""constants for the Transportation Transport protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

__all__ = ['T2_AID_SNMP_TRAP', 'T2_AID_PORTS', 'T2_IMPLICIT_PORT']

#: The Application Identifier prefixed to an SNMP trap, which is no octet of it
#: (NTCIP 2201 v01.15 section 2.2.4).
T2_AID_SNMP_TRAP = 0x31

#: The Application Identifier followed by the Source and Destination Ports, the
#: upper layer PDU after them (NTCIP 2201 v01.15 section 2.2.4).
T2_AID_PORTS = 0x41

#: The port each other Application Identifier implies for both ports (NTCIP 2201
#: v01.15 section 2.2.4): an SNMP message's 161 under ``0x30`` and an SNMP trap's
#: 162 under :data:`T2_AID_SNMP_TRAP`, and an STMP message's 501 under ``0x81``
#: to ``0xFD``. The AID of an SNMP or STMP message is its first octet.
T2_IMPLICIT_PORT = {
    0x30: 161,
    T2_AID_SNMP_TRAP: 162,
    **dict.fromkeys(range(0x81, 0xFE), 501),
}  # type: dict[int, int]
