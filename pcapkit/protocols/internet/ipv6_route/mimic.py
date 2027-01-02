# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6-Route
======================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6-Route, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.ipv6.routing import Routing as Enum_Routing
from pcapkit.corekit.schema.ext_len import ext_len_to_octets
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict, engine_verdict

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['MIMIC_RULES', 'ipv6_route_scapy_tail']


def ipv6_route_scapy_tail(hdr_ext_len: int, type: Enum_Routing | int, *, held: Optional[int] = None) -> int:
    """Octets of an IPv6-Route header that Scapy 2.8.0 hands to the next layer.

    Scapy 2.8.0's :file:`scapy/layers/inet6.py` reads every routing type but a
    Segment Routing Header as ``IPv6ExtHdrRouting``, whose
    ``IP6ListField.getfield`` reads ``8 * Hdr Ext Len`` octets as whole 16-octet
    addresses and leaves a remainder short of one to the payload. So under
    :data:`~pcapkit.utilities.config.MIMIC` set to ``'scapy'`` an odd
    ``Hdr Ext Len`` leaves the next layer the header's last eight octets
    (:issue:`3380`, :issue:`3405`), and where the octets end before them, those
    past the whole addresses they hold (:issue:`3398`).
    ``IPv6ExtHdrSegmentRouting`` reads a Segment Routing Header by its own
    fields.

    Args:
        hdr_ext_len: raw ``Hdr Ext Len`` field value, as read off the wire.
        type: Routing type.
        held: Octets of the header, and of what follows it, that the data
            holds; :obj:`None` for the whole header.

    Returns:
        For such a header, the octets ``Hdr Ext Len`` declares past those Scapy
        reads, ``8`` where ``held`` reaches the last eight or is short of the
        eight fixed octets, which Scapy cannot read. ``0`` otherwise.

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.ipv6_route.schema` (:issue:`4338`).

    """
    if (engine_verdict(MIMIC_RULES.tail) != Verdict.PAYLOAD or not hdr_ext_len % 2
            or type == Enum_Routing.Segment_Routing_Header):
        return 0
    total = ext_len_to_octets(hdr_ext_len)
    if held is None or held < 8:
        return 8
    return total - 8 - (min(held, total) - 8) // 16 * 16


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
    Rule('rt0_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('rt0_seg_left', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('rpl_pad', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('srh_seg_left', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A Type 2 Segments Left but 1, which Wireshark flags.
    Rule('type2_seg_left', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A Type 2 Hdr Ext Len but 2: ``dissect_routing6_mipv6`` reads the home address past a shorter one.
    Rule('type2_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('type2_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda length: length < 2),
    # An RPL Hdr Ext Len giving no whole number of addresses: ``dissect_routing6_rpl`` truncates the division,
    # flagging only an ``n`` below 0, and reads past the header where Addresses[n] alone outgrows it.
    Rule('rpl_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('rpl_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda length, remainder, width, pad: bool(length) and -width < remainder < -pad),
    Rule('rpl_length', MimicEngine.WIRESHARK, Verdict.ACCEPT,
         when=lambda length, remainder, width, pad: not (length and remainder <= -2 * width)),
    # An RPL Segments Left past ``n``: Wireshark flags it against the count it truncates toward zero,
    # 0 under a Hdr Ext Len of 0, and not against a count below 0.
    Rule('rpl_seg_left', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('rpl_seg_left', MimicEngine.WIRESHARK, Verdict.ACCEPT,
         when=lambda length, remainder, width, seg_left: not 0 <= (
        (abs(remainder) // width * (1 if remainder >= 0 else -1) + 1) if length else 0) < seg_left),
    # A CRH Segments Left past its SIDs, or at their count, which RFC 9631 allows:
    # ``dissect_routing6_crh`` reads SID[Segments Left] and throws past the data.
    Rule('crh_seg_left', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('crh_seg_left', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('crh_seg_left_last', MimicEngine.WIRESHARK, Verdict.REFUSE),
    # Read on by every engine: unassigned SRH Flags, a Pad TLV's Length, padding or neighbour, and an
    # HMAC TLV's RESERVED, size or offset.
    Rule('srh_flags', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('pad_tlv', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('hmac_tlv', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # An RPL CmprI or CmprE behind IPv4: ``dissect_routing6_rpl`` leaves the routing data undecoded.
    Rule('rpl_elided', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An RPL rebuild without its length, whose Pad octets Scapy handed on (#4078).
    Rule('rpl_pad_length', MimicEngine.SCAPY, Verdict.REFUSE),
    # A header of an odd Hdr Ext Len cut where ``IPv6ExtHdrRouting`` and ``IPv6ExtHdrSegmentRouting`` fail on it.
    Rule('odd_length_cut', MimicEngine.SCAPY, Verdict.REFUSE),
    # An odd Hdr Ext Len's last eight octets, or those past the whole addresses held, which
    # ``IPv6ExtHdrRouting`` hands to the next layer (#3380, #3398, #3405).
    Rule('tail', MimicEngine.SCAPY, Verdict.PAYLOAD),
    # A parse whose addresses end inside the routing type's fields, whose rebuild writes the octets
    # held (#3398).
    Rule('held_rebuild', MimicEngine.SCAPY, Verdict.HELD),
    # An SRH TLV whose Length disagrees with its fields, as ``OptionField`` asks of it, an HMAC TLV being the
    # one it can: Wireshark flags it, and DPKT and Scapy read it silently.
    Rule('srh_tlv_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
)
