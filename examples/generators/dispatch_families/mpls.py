# -*- coding: utf-8 -*-
"""The ``mpls`` family: ``MPLS.__proto__``, keyed by the label at the bottom of the stack (#3013).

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


def _registry() -> 'Any':
    from pcapkit.protocols.link.mpls.protocol import MPLS
    return MPLS.__proto__


def _build(code: 'Any') -> 'Any':
    from pcapkit.const.mpls.label import Label
    from pcapkit.const.reg.ethertype import EtherType
    from pcapkit.protocols.link.mpls.protocol import MPLS

    _ip4, _ip6, _tcp = generator._ip4, generator._ip6, generator._tcp
    if code == Label.IPv4_Explicit_NULL_Label:
        payload = _ip4(6, _tcp(9999))
    elif code == Label.IPv6_Explicit_NULL_Label:
        payload = _ip6(6, _tcp(9999))
    else:  # pragma: no cover
        raise LookupError(f'mpls: no payload builder for {code!r}')
    # A label above ``code``, so that the dispatch is on the bottom of the stack.
    stack = [{'label': 16, 'ttl': 64}, {'label': code, 'ttl': 64}]
    frame = generator._ethernet(EtherType.MPLS, bytes(MPLS.from_fields(stack=stack, payload=payload)))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=1), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('mpls', _registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'mpls/IPv4_Explicit_NULL_Label': ('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
    'mpls/IPv6_Explicit_NULL_Label': ('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
}
