# -*- coding: utf-8 -*-
"""The ``link`` family: ``Link.__proto__``, keyed by EtherType (#496).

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
    from pcapkit.protocols.link.link import Link
    return Link.__proto__


def _payload(code: 'int') -> 'bytes':
    """The registered target's own wire bytes for ``code``, as an Ethernet payload."""
    from pcapkit.const.reg.ethertype import EtherType

    if code == EtherType.Address_Resolution_Protocol:
        from pcapkit.protocols.link.arp.protocol import ARP
        return bytes(ARP.from_fields(oper=1))
    if code == EtherType.Reverse_Address_Resolution_Protocol:
        from pcapkit.protocols.application.rarp.protocol import RARP

        # ARP/RARP/InARP/DRARP all report their alias from the wire ``oper``
        # field rather than from the dispatching EtherType (``ARP.read`` in
        # pcapkit/protocols/link/arp/protocol.py, per #496), so ``oper`` has to land in
        # the RARP range (3, 4) or this would silently probe ARP instead while
        # still "passing".
        return bytes(RARP.from_fields(oper=3))
    if code == EtherType.Customer_VLAN_Tag_Type:
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        return bytes(C_Tag.from_fields(vid=200, type=0x0800, payload=generator._ip4(6, generator._tcp(9999))))
    if code == EtherType.IEEE_Std_802_1Q_Service_VLAN_tag_identifier:
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        return bytes(S_Tag.from_fields(vid=100, type=0x0800, payload=generator._ip4(6, generator._tcp(9999))))
    if code == EtherType.Internet_Protocol_version_4:
        return generator._ip4(6, generator._tcp(9999))
    if code == EtherType.Internet_Protocol_version_6:
        return generator._ip6(6, generator._tcp(9999))
    if code == 0x8137:  # Novell IPX.
        from pcapkit.protocols.internet.ipx.protocol import IPX
        return bytes(IPX.from_fields())
    if code == EtherType.Point_to_Point_Protocol:
        return generator._ppp(generator._ip4(6, generator._tcp(9999)))
    if code == EtherType.PPP_over_Ethernet_Discovery_Stage:
        from pcapkit.const.pppoe.code import Code
        from pcapkit.protocols.link.pppoe.protocol import PPPoE
        return bytes(PPPoE.from_fields(code=Code.PADI_Initiation, tags=[(0x0101, b'')]))
    if code == EtherType.PPP_over_Ethernet_Session_Stage:
        from pcapkit.protocols.link.pppoe.protocol import PPPoE
        return bytes(PPPoE.from_fields(session_id=1, payload=generator._ppp(generator._ip4(6, generator._tcp(9999)),
                                                                            acfc=True)))
    if code == EtherType.IEEE_Std_802_1X_Port_based_network_access_control:
        from pcapkit.const.eapol.packet_type import PacketType
        from pcapkit.protocols.link.eapol.protocol import EAPOL
        return bytes(EAPOL.from_fields(version=2, type=PacketType.EAPOL_Start))
    if code in (EtherType.MPLS, EtherType.MPLS_with_upstream_assigned_label):
        from pcapkit.protocols.link.mpls.protocol import MPLS
        return bytes(MPLS.from_fields(stack=[{'label': 0, 'ttl': 64}], payload=generator._ip4(6, generator._tcp(9999))))
    raise LookupError(f'link: no payload builder for {code!r}')  # pragma: no cover


def _build(code: 'int') -> 'Any':
    frame = generator._ethernet(int(code), _payload(code))
    return generator._extract_first(generator._pcap_bytes((frame,), linktype=1), '.pcap')


def _enum() -> 'Any':
    from pcapkit.const.reg.ethertype import EtherType
    return EtherType


#: The families this module adds.
FAMILIES = (
    generator.Family('link', _registry, _build, _enum),
)

#: The class each case of :data:`FAMILIES` is pinned to, as
#: :data:`examples.generators.dispatch.PINNED_TARGETS` describes.
PINNED_TARGETS = {
    'link/Address_Resolution_Protocol': ('pcapkit.protocols.link.arp.protocol', 'ARP'),
    'link/Reverse_Address_Resolution_Protocol': ('pcapkit.protocols.application.rarp.protocol', 'RARP'),
    'link/Customer_VLAN_Tag_Type': ('pcapkit.protocols.link.c_tag.protocol', 'C_Tag'),
    'link/IEEE_Std_802_1Q_Service_VLAN_tag_identifier': ('pcapkit.protocols.link.s_tag.protocol', 'S_Tag'),
    'link/Internet_Protocol_version_4': ('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
    'link/Internet_Protocol_version_6': ('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
    'link/Novell_Inc_0x8137': ('pcapkit.protocols.internet.ipx.protocol', 'IPX'),
    'link/Point_to_Point_Protocol': ('pcapkit.protocols.link.ppp.protocol', 'PPP'),
    'link/PPP_over_Ethernet_Discovery_Stage': ('pcapkit.protocols.link.pppoe.protocol', 'PPPoE'),
    'link/PPP_over_Ethernet_Session_Stage': ('pcapkit.protocols.link.pppoe.protocol', 'PPPoE'),
    'link/IEEE_Std_802_1X_Port_based_network_access_control': ('pcapkit.protocols.link.eapol.protocol',
                                                                'EAPOL'),
    'link/MPLS': ('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
    'link/MPLS_with_upstream_assigned_label': ('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
}
