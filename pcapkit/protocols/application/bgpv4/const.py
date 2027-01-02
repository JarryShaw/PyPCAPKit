# -*- coding: utf-8 -*-
"""constants for BGPv4 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional

__all__ = [
    'BGP_VERSION', 'BGP_EXTENDED_LENGTH', 'BGP_WELL_KNOWN', 'BGP_OPTIONAL_TRANSITIVE',
    'BGP_OPTIONAL_NON_TRANSITIVE', 'BGP_ATTRIBUTE_LENGTH', 'BGP_CAPABILITY_LENGTH',
    'BGP_PREFIX_FAMILIES', 'BGP_PREFIX_SAFIS', 'BGP_WIRESHARK_ATTRIBUTE_FIXED',
    'BGP_WIRESHARK_ATTRIBUTE_ITEM', 'BGP_WIRESHARK_CAPABILITY_FIXED', 'BGP_WIRESHARK_ERROR_CODES',
    'BGP_SCAPY_CAPABILITY_FIXED', 'BGP_SCAPY_ATTRIBUTES', 'BGP_SCAPY_ATTRIBUTE_FIXED', 'BGP_SCAPY_NEXT_HOPS',
    'BGP_SCAPY_EXTENDED_COMMUNITY_FIXED',
]

#: Version of BGP an OPEN carries (:rfc:`4271#section-4.2`).
BGP_VERSION = 4
#: Non-Ext OP Type of an OPEN in the extended Optional Parameters format (:rfc:`9072#section-2`).
BGP_EXTENDED_LENGTH = 255

#: Well-known attributes, neither optional nor partial (:rfc:`4271#section-5`).
BGP_WELL_KNOWN = frozenset({1, 2, 3, 5, 6})
#: Optional transitive attributes, AGGREGATOR (:rfc:`4271#section-5.1.7`), COMMUNITIES
#: (:rfc:`1997`), EXTENDED_COMMUNITIES (:rfc:`4360#section-2`), AS4_PATH and AS4_AGGREGATOR
#: (:rfc:`6793#section-3`), LARGE_COMMUNITY (:rfc:`8092#section-3`) and OTC (:rfc:`9234#section-5`).
BGP_OPTIONAL_TRANSITIVE = frozenset({7, 8, 16, 17, 18, 32, 35})
#: Optional non-transitive attributes, MULTI_EXIT_DISC (:rfc:`4271#section-5.1.4`),
#: ORIGINATOR_ID and CLUSTER_LIST (:rfc:`4456#section-8`), MP_REACH_NLRI and MP_UNREACH_NLRI
#: (:rfc:`4760#section-3`), which are never partial.
BGP_OPTIONAL_NON_TRANSITIVE = frozenset({4, 9, 10, 14, 15})

#: The Lengths each attribute value takes, by the name of its methods in
#: :attr:`BGPv4.__attribute__ <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__attribute__>`,
#: each the fields of a :class:`~pcapkit.utilities.conformance.Length` (:issue:`3945`):
#: one of a fixed length (:rfc:`7606#section-7`, :rfc:`9234#section-5`); a list, a non-zero
#: multiple of its item within the 65535 octets an Extended Length gives (:rfc:`4271#section-4.3`,
#: :rfc:`7606#section-7`, :rfc:`8092#section-5`); and an MP_REACH_NLRI or MP_UNREACH_NLRI, its
#: fixed fields at least (:rfc:`4760#section-3`, :rfc:`4760#section-4`).
BGP_ATTRIBUTE_LENGTH = {
    'origin': (1, True), 'next_hop': (4, True), 'integer': (4, True), 'empty': (0, True),
    'communities': (range(4, 0x10000, 4), True), 'cluster_list': (range(4, 0x10000, 4), True),
    'extended_communities': (range(8, 0x10000, 8), True), 'large_communities': (range(12, 0x10000, 12), True),
    'mp_reach_nlri': (5, False), 'mp_unreach_nlri': (3, False),
}  # type: dict[str, tuple[int | range, bool]]
#: The Lengths each capability value takes, by the name of its methods in
#: :attr:`BGPv4.__capability__ <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__capability__>`,
#: as :data:`BGP_ATTRIBUTE_LENGTH` gives them (:rfc:`4760#section-8`, :rfc:`2918#section-3`,
#: :rfc:`8654#section-3`, :rfc:`6793#section-3`, :rfc:`7313#section-3.1`): a Graceful Restart,
#: its Restart Flags and Time and four octets per address family (:rfc:`4724#section-3`), and an
#: ADD-PATH, four per address family, one or more (:rfc:`7911#section-4`), within the 255 octets
#: a Capability Length gives (:rfc:`5492#section-4`).
BGP_CAPABILITY_LENGTH = {
    'empty': (0, True), 'multiprotocol': (4, True), 'four_octet_as': (4, True),
    'graceful_restart': (range(2, 0x100, 4), True), 'add_path': (range(4, 0x100, 4), True),
}  # type: dict[str, tuple[int | range, bool]]

#: Address families whose NLRI are prefixes (:rfc:`4271#section-4.3`, :rfc:`4760#section-5`),
#: by AFI to the octets of an address, for the SAFIs of :data:`BGP_PREFIX_SAFIS`.
BGP_PREFIX_FAMILIES = {1: 4, 2: 16}  # type: dict[int, int]
#: Subsequent address families whose NLRI are prefixes, unicast and multicast
#: (:rfc:`4760#section-6`).
BGP_PREFIX_SAFIS = frozenset({1, 2})

#: The attribute lengths ``dissect_bgp_path_attr`` in :file:`epan/dissectors/packet-bgp.c`
#: flags any other of, by Type Code.
BGP_WIRESHARK_ATTRIBUTE_FIXED = {
    1: (1,), 3: (4,), 4: (4,), 5: (4,), 6: (0,), 7: (6, 8), 9: (4,), 18: (8,), 35: (4,),
}  # type: dict[int, tuple[int, ...]]
#: The item of each attribute ``dissect_bgp_path_attr`` flags a length not a multiple of,
#: zero octets among the multiples, by Type Code.
BGP_WIRESHARK_ATTRIBUTE_ITEM = {8: 4, 10: 4, 16: 8}  # type: dict[int, int]
#: The capability lengths ``dissect_bgp_capability_item`` flags any other of, by Capability
#: Code, of the capabilities :attr:`BGPv4.__capability__
#: <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__capability__>` decodes.
BGP_WIRESHARK_CAPABILITY_FIXED = {1: 4, 2: 0, 65: 4, 70: 0}  # type: dict[int, int]
#: The Error Codes ``dissect_bgp_notification`` knows the subcodes of, and does not flag.
BGP_WIRESHARK_ERROR_CODES = frozenset(range(1, 8))

#: Value octets read ahead of any list by the classes Scapy 2.8.0 reads a capability of fixed
#: fields with, ``BGPCapMultiprotocol``, ``BGPCapGracefulRestart`` and ``BGPCapFourBytesASN``,
#: by Capability Code; ``BGPCapGeneric`` keeps another's value as octets
#: (:file:`scapy/contrib/bgp.py`).
BGP_SCAPY_CAPABILITY_FIXED = {1: 4, 64: 2, 65: 4}  # type: dict[int, int]
#: The attributes Scapy 2.8.0's ``_PathAttrPacketField`` hands to a class, by Type Code; it keeps
#: another as ``Raw``.
BGP_SCAPY_ATTRIBUTES = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 16, 17, 25, 32})
#: Value octets the fixed fields of those classes read, of the attributes read by fixed fields
#: alone, by Type Code.
BGP_SCAPY_ATTRIBUTE_FIXED = {1: 1, 3: 4, 4: 4, 5: 4, 6: 0, 7: 6, 8: 4, 9: 4}  # type: dict[int, int]
#: The AFIs and next hop lengths ``BGPPAMPReachNLRI`` reads a next hop of; for another it reads
#: the Reserved from the next hop's first octet.
BGP_SCAPY_NEXT_HOPS = frozenset({(1, 4), (2, 16), (2, 32)})
#: The extended communities ``_ExtCommValuePacketField`` reads by a class of six octets, by the
#: high-order octet of their Type to the low-order ones it does so for, :obj:`None` for all; it
#: keeps another's value as ``Raw``, but for one of 0x81 or 0x82, which it names no class for.
BGP_SCAPY_EXTENDED_COMMUNITY_FIXED = {
    0x00: None, 0x01: None, 0x02: None, 0x40: None, 0x41: None, 0x42: None,
    0x80: frozenset({6, 7, 8, 9}), 0x81: frozenset({8}), 0x82: frozenset({8}),
}  # type: dict[int, Optional[frozenset[int]]]
