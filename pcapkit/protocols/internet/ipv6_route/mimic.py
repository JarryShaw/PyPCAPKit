# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6-Route
======================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6-Route, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, on a header breaking a rule
#: (:ref:`mimic-mode-ipv6-route`). DPKT's ``IP6RoutingHeader.unpack``
#: (:file:`dpkt/ip6.py`), and Scapy's ``IPv6ExtHdrRouting`` and
#: ``IPv6ExtHdrSegmentRouting`` (:file:`scapy/layers/inet6.py`), check none of
#: the rules. Wireshark's dissectors in :file:`epan/dissectors/packet-ipv6.c`
#: flag some, as unset, and throw past the data on others; a callable works
#: Wireshark's verdict out from the header.
MIMIC_RULES = RuleSet(
    # Flagged by Wireshark: a Type 0 Hdr Ext Len odd or Segments Left past it, an RPL Pad with CmprI
    # and CmprE both 0, an SRH Segments Left past Last Entry.
    Rule('rt0_length', ('dpkt', 'scapy'), 'accept'),
    Rule('rt0_seg_left', ('dpkt', 'scapy'), 'accept'),
    Rule('rpl_pad', ('dpkt', 'scapy'), 'accept'),
    Rule('srh_seg_left', ('dpkt', 'scapy'), 'accept'),
    # A Type 2 Segments Left but 1, which Wireshark flags.
    Rule('type2_seg_left', ('dpkt', 'scapy'), 'accept'),
    # A Type 2 Hdr Ext Len but 2: ``dissect_routing6_mipv6`` reads the home address past a shorter one.
    Rule('type2_length', ('dpkt', 'scapy'), 'accept'),
    Rule('type2_length', 'wireshark', 'refuse', when=lambda length: length < 2),
    # An RPL Hdr Ext Len giving no whole number of addresses: ``dissect_routing6_rpl`` truncates the division,
    # flagging only an ``n`` below 0, and reads past the header where Addresses[n] alone outgrows it.
    Rule('rpl_length', ('dpkt', 'scapy'), 'accept'),
    Rule('rpl_length', 'wireshark', 'refuse',
         when=lambda length, remainder, width, pad: bool(length) and -width < remainder < -pad),
    Rule('rpl_length', 'wireshark', 'accept',
         when=lambda length, remainder, width, pad: not (length and remainder <= -2 * width)),
    # An RPL Segments Left past ``n``: Wireshark flags it against the count it truncates toward zero,
    # 0 under a Hdr Ext Len of 0, and not against a count below 0.
    Rule('rpl_seg_left', ('dpkt', 'scapy'), 'accept'),
    Rule('rpl_seg_left', 'wireshark', 'accept', when=lambda length, remainder, width, seg_left: not 0 <= (
        (abs(remainder) // width * (1 if remainder >= 0 else -1) + 1) if length else 0) < seg_left),
    # A CRH Segments Left past its SIDs, or at their count, which RFC 9631 allows:
    # ``dissect_routing6_crh`` reads SID[Segments Left] and throws past the data.
    Rule('crh_seg_left', 'wireshark', 'refuse'),
    Rule('crh_seg_left', ('dpkt', 'scapy'), 'accept'),
    Rule('crh_seg_left_last', 'wireshark', 'refuse'),
    # Read on by every engine: unassigned SRH Flags, a Pad TLV's Length, padding or neighbour, and an
    # HMAC TLV's RESERVED, size or offset.
    Rule('srh_flags', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('pad_tlv', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('hmac_tlv', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # An RPL CmprI or CmprE behind IPv4: ``dissect_routing6_rpl`` leaves the routing data undecoded.
    Rule('rpl_elided', 'wireshark', 'accept'),
    # An RPL rebuild without its length, whose Pad octets Scapy handed on (#4078).
    Rule('rpl_pad_length', 'scapy', 'refuse'),
    # A header of an odd Hdr Ext Len cut where ``IPv6ExtHdrRouting`` and ``IPv6ExtHdrSegmentRouting`` fail on it.
    Rule('odd_length_cut', 'scapy', 'refuse'),
)
