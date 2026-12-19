# -*- coding: utf-8 -*-
"""The ``t2`` family: ``T2.__proto__``, keyed by port (#3546).

A family module of :file:`examples/generators/dispatch.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/dispatch.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: An SNMPv1 GetRequest-PDU of community ``public`` for sysDescr.0 (RFC 1157,
#: section 4.1), as the ``udp`` family probes port 161 with.
_SNMP_GET = bytes.fromhex('3026' '020100' '0406' '7075626c6963' 'a019' '020101' '020100' '020100'
                          '300e' '300c' '0608' '2b06010201010100' '0500')


def _registry() -> 'Any':
    from pcapkit.protocols.transport.t2.protocol import T2
    return T2.__proto__


def _build(port: 'int') -> 'Any':
    from pcapkit.const.ppp.protocol import Protocol
    from pcapkit.protocols.transport.t2.protocol import T2

    if port not in (161, 162):  # pragma: no cover
        raise LookupError(f't2: no payload builder for port {port!r}')
    # The PDU of Application Identifier 0x41, whose ports name the one probed (NTCIP 2201 s2.2.4).
    pdu = bytes(T2.from_fields(aid=0x41, srcport=port, dstport=port, payload=_SNMP_GET))
    frame = generator._ppp(pdu, protocol=int(Protocol.NTCITS_IPI))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=9), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('t2', _registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    't2/161': ('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
    't2/162': ('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
}
