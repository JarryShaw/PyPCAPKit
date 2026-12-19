# -*- coding: utf-8 -*-
"""The ``ppp`` family: ``PPP.__proto__``, keyed by PPP protocol number (#2817).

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
    from pcapkit.protocols.link.ppp.protocol import PPP
    return PPP.__proto__


def _build(code: 'Any') -> 'Any':
    from pcapkit.const.ppp.protocol import Protocol
    from pcapkit.protocols.application.cdp.protocol import CDP
    from pcapkit.protocols.internet.ipx.protocol import IPX
    from pcapkit.protocols.link.eap.protocol import EAP
    from pcapkit.protocols.link.mpls.protocol import MPLS
    from pcapkit.protocols.link.ppp.protocol import PPP
    from pcapkit.protocols.transport.t2.protocol import T2

    _ip4, _ip6, _tcp = generator._ip4, generator._ip6, generator._tcp
    if code == Protocol.Internet_Protocol_version_4:
        payload = _ip4(6, _tcp(9999))
    elif code == Protocol.Novell_IPX:
        payload = bytes(IPX.from_fields())
    elif code == Protocol.Multi_Link:
        # A fragment both beginning and ending its packet, PPP without Address and
        # Control fields (RFC 1990 Section 3).
        inner = generator._ppp(_ip4(6, _tcp(9999)), acfc=True)
        frame = bytes(PPP.from_fields(protocol=code, multilink={'sequence': 1}, payload=inner))
        return generator._extract_first(generator._pcap_bytes((frame,), linktype=9), '.pcap')
    elif code == Protocol.Internet_Protocol_version_6:
        payload = _ip6(6, _tcp(9999))
    elif code == Protocol.Extensible_Authentication_Protocol:
        payload = bytes(EAP.from_fields(code=2, identifier=1, data={'text': 'user'}))
    elif code in (Protocol.MPLS_Unicast, Protocol.MPLS_Multicast):
        payload = bytes(MPLS.from_fields(stack=[{'label': 0, 'ttl': 64}], payload=_ip4(6, _tcp(9999))))
    elif code == Protocol.NTCITS_IPI:
        payload = bytes(T2.from_fields(aid=0x41, srcport=69, dstport=69, payload=b'\x00\x01'))
    elif code == Protocol.Cisco_Discovery_Protocol:
        payload = bytes(CDP.from_fields(tlvs=[(1, b'R1'), (3, b'Eth0')]))
    else:  # pragma: no cover
        raise LookupError(f'ppp: no payload builder for {code!r}')
    frame = generator._ppp(payload, protocol=int(code))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=9), '.pcap')


#: The families this module adds.
FAMILIES = (
    generator.Family('ppp', _registry, _build),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'ppp/Internet_Protocol_version_4': ('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
    'ppp/Novell_IPX': ('pcapkit.protocols.internet.ipx.protocol', 'IPX'),
    'ppp/Multi_Link': ('pcapkit.protocols.link.ppp.protocol', 'PPP'),
    'ppp/Internet_Protocol_version_6': ('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
    'ppp/Extensible_Authentication_Protocol': ('pcapkit.protocols.link.eap.protocol', 'EAP'),
    'ppp/MPLS_Unicast': ('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
    'ppp/MPLS_Multicast': ('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
    'ppp/NTCITS_IPI': ('pcapkit.protocols.transport.t2.protocol', 'T2'),
    'ppp/Cisco_Discovery_Protocol': ('pcapkit.protocols.application.cdp.protocol', 'CDP'),
}
