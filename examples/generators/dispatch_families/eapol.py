# -*- coding: utf-8 -*-
"""The ``eapol`` family: ``EAPOL.__proto__``, keyed by Packet Type (#2974).

A family module of :file:`examples/generators/dispatch.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615). Each
case is an EAPOL PDU in an Ethernet II frame at EtherType ``0x888E``.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/dispatch.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any


def _registry() -> 'Any':
    from pcapkit.protocols.link.eapol.protocol import EAPOL
    return EAPOL.__proto__


def _build(code: 'Any') -> 'Any':
    from pcapkit.const.eapol.packet_type import PacketType
    from pcapkit.protocols.link.eap.protocol import EAP
    from pcapkit.protocols.link.eapol.protocol import EAPOL

    if code == PacketType.EAPOL_EAP:
        payload = bytes(EAP.from_fields(code=2, identifier=1, data={'text': 'user'}))
    else:  # pragma: no cover
        raise LookupError(f'eapol: no payload builder for {code!r}')
    pdu = bytes(EAPOL.from_fields(version=2, type=code, payload=payload))
    frame = generator._ethernet(0x888E, pdu)
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=1), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('eapol', _registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'eapol/EAPOL_EAP': ('pcapkit.protocols.link.eap.protocol', 'EAP'),
}
