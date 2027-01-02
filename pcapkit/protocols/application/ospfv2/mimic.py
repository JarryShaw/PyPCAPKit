# -*- coding: utf-8 -*-
"""Mimic Mode Tables for OSPFv2
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for OSPFv2, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.ospf.authentication import Authentication as Enum_Authentication
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, and
#: :ref:`mimic-mode-ospfv2` lists.
MIMIC_RULES = RuleSet(
    # The Instance ID of RFC 6549, which DPKT's OSPF and Scapy's OSPF_Hdr read as the high
    # octet of a 16-bit AuType, as RFC 2328 A.3.1 lays it out (#4430).
    Rule('instance_id', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.AUTYPE),
    # The Authentication of AuType 2, which DPKT's OSPF reads as 8 octets (#4422).
    Rule('authentication', MimicEngine.DPKT, Verdict.OCTETS),
    # The Authentication of AuType 3 (RFC 7474), which none of the engines reads: Wireshark's
    # dissect_ospf takes it as unknown octets and places no digest, DPKT's OSPF and Scapy's
    # OSPF_Hdr read every Authentication as 8 octets (#4357).
    Rule('extended_authentication', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.OCTETS),
    # The digest after the packet, which DPKT's OSPF and Scapy's OSPF_Hdr leave to what
    # follows, with no digest of their own (#4422).
    Rule('digest', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.UNPLACED),
    # The reserved octets of AuType 2 and 3, which each reads silently: dissect_ospf never
    # dissects AuType 2's, DPKT's OSPF keeps them in its 8 octets and Scapy's OSPF_Hdr as
    # reserved, and none reads AuType 3's but as octets (#4421).
    Rule('reserved', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # The checksum under cryptographic authentication, which RFC 2328 D.4.3 leaves uncalculated:
    # dissect_ospf verifies one that is not zero, whatever the AuType, and Scapy's
    # OSPF_Hdr.post_build computes one left out under every AuType but 2 (#4357).
    Rule('cryptographic_checksum', MimicEngine.WIRESHARK, Verdict.VERIFY),
    Rule('cryptographic_checksum', MimicEngine.SCAPY, Verdict.COMPUTE,
         when=lambda auth_type: auth_type != Enum_Authentication.Cryptographic_authentication),
)
