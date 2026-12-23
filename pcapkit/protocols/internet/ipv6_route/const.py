# -*- coding: utf-8 -*-
"""constants for IPv6-Route protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine, on a header breaking a rule
#: (:ref:`mimic-mode-ipv6-route`). DPKT's ``IP6RoutingHeader.unpack``
#: (:file:`dpkt/ip6.py`), and Scapy's ``IPv6ExtHdrRouting`` and
#: ``IPv6ExtHdrSegmentRouting`` (:file:`scapy/layers/inet6.py`), check none of
#: the rules. Wireshark's dissectors in :file:`epan/dissectors/packet-ipv6.c`
#: flag some, as unset, and throw past the data on others; a callable works
#: Wireshark's verdict out from the header.
_MIMIC_RULES = {
    # Flagged by Wireshark: a Type 0 Hdr Ext Len odd or Segments Left past it, an RPL Pad with CmprI
    # and CmprE both 0, an SRH Segments Left past Last Entry.
    'rt0_length': {'dpkt': 'accept', 'scapy': 'accept'},
    'rt0_seg_left': {'dpkt': 'accept', 'scapy': 'accept'},
    'rpl_pad': {'dpkt': 'accept', 'scapy': 'accept'},
    'srh_seg_left': {'dpkt': 'accept', 'scapy': 'accept'},
    # A Type 2 Segments Left but 1, which Wireshark flags.
    'type2_seg_left': {'dpkt': 'accept', 'scapy': 'accept'},
    # A Type 2 Hdr Ext Len but 2: ``dissect_routing6_mipv6`` reads the home address past a shorter one.
    'type2_length': {'wireshark': lambda length: 'refuse' if length < 2 else None,
                     'dpkt': 'accept', 'scapy': 'accept'},
    # An RPL Hdr Ext Len giving no whole number of addresses: ``dissect_routing6_rpl`` truncates the division,
    # flagging only an ``n`` below 0, and reads past the header where Addresses[n] alone outgrows it.
    'rpl_length': {'wireshark': lambda length, remainder, width, pad: (
        None if length and remainder <= -2 * width else
        'refuse' if length and -width < remainder < -pad else 'accept'),
        'dpkt': 'accept', 'scapy': 'accept'},
    # An RPL Segments Left past ``n``: Wireshark flags it against the count it truncates toward zero,
    # 0 under a Hdr Ext Len of 0, and not against a count below 0.
    'rpl_seg_left': {'wireshark': lambda length, remainder, width, seg_left: (
        None if 0 <= ((abs(remainder) // width * (1 if remainder >= 0 else -1) + 1) if length else 0) < seg_left
        else 'accept'),
        'dpkt': 'accept', 'scapy': 'accept'},
    # A CRH Segments Left past its SIDs, or at their count, which RFC 9631 allows:
    # ``dissect_routing6_crh`` reads SID[Segments Left] and throws past the data.
    'crh_seg_left': {'wireshark': 'refuse', 'dpkt': 'accept', 'scapy': 'accept'},
    'crh_seg_left_last': {'wireshark': 'refuse'},
    # Read on by every engine: unassigned SRH Flags, a Pad TLV's Length, padding or neighbour, and an
    # HMAC TLV's RESERVED, size or offset.
    'srh_flags': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'pad_tlv': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'hmac_tlv': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    # An RPL CmprI or CmprE behind IPv4: ``dissect_routing6_rpl`` leaves the routing data undecoded.
    'rpl_elided': {'wireshark': 'accept'},
    # An RPL rebuild without its length, whose Pad octets Scapy handed on (#4078).
    'rpl_pad_length': {'scapy': 'refuse'},
}  # type: dict[str, dict[str, Any]]
