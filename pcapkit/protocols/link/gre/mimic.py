# -*- coding: utf-8 -*-
"""Mimic Mode Tables for GRE
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for GRE, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.protocols.link.gre.schema import FlagsType

__all__ = ['MIMIC_RULES']

#: The Protocol Types ``dissect_gre`` reads a version 0 header at as :rfc:`2637`'s,
#: the 3GPP2 and CDMA2000 A10 UBS EtherTypes (:file:`epan/etypes.h`).
_WIRESHARK_ENHANCED = frozenset({0x88D2, 0x8881})
#: The Protocol Type Scapy 2.8.0's ``GRE`` dispatches to its ``GRE_PPTP`` at.
_SCAPY_PPTP = 0x880B


def _ack(flags: FlagsType) -> bool:
    """Whether Acknowledgment Present, bit 8 of the flags word, is set."""
    return bool(flags['reserved_2'] >> 4 & 1)


#: Each engine's verdict on Routing Present and Acknowledgment Present, for the
#: flags and the Protocol Type (``'layout'``): refused where the engine reads the
#: fields they add, and read silently elsewhere. Each reads :rfc:`1701`'s Routing
#: at bit 1. At bit 8, DPKT's ``GRE`` reads an ``ack`` at any version,
#: ``dissect_gre`` an Acknowledgment Number at the types above, and Scapy 2.8.0's
#: ``GRE_PPTP`` an ``ack_number``. On ``C`` and ``K`` at a Protocol Type
#: (``'checksum_key'``), Scapy 2.8.0's ``GRE.dispatch_hook`` sends every header at
#: its type to ``GRE_PPTP``, which reads ``payload_len`` and ``call_id`` and never
#: a Checksum or Offset, so only one with ``C`` clear and ``K`` set lines up
#: (:issue:`4394`); the others read :rfc:`2784`'s layout there. Each reads the
#: other Reserved0 bits, and Reserved1, silently (``'reserved'``): ``dissect_gre``
#: as ``gre.flags.strict_source_route``, ``gre.flags.recursion_control``,
#: ``gre.flags.reserved`` and ``gre.offset``, with no expert info, DPKT's ``GRE``
#: within ``flags`` and as ``off``, and Scapy 2.8.0's as ``strict_route_source``,
#: ``recursion_control``, ``flags`` and ``offset`` (:ref:`mimic-mode-gre`).
MIMIC_RULES = RuleSet(
    Rule('layout', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.REFUSE,
         when=lambda flags, proto: bool(flags['reserved_1'])),
    Rule('layout', MimicEngine.DPKT, Verdict.REFUSE, when=lambda flags, proto: _ack(flags)),
    Rule('layout', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda flags, proto: _ack(flags) and int(proto) in _WIRESHARK_ENHANCED),
    Rule('layout', MimicEngine.SCAPY, Verdict.REFUSE,
         when=lambda flags, proto: _ack(flags) and int(proto) == _SCAPY_PPTP),
    Rule('layout', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('checksum_key', MimicEngine.SCAPY, Verdict.REFUSE,
         when=lambda flags, proto: int(proto) == _SCAPY_PPTP and bool(
        flags['checksum_present'] or not flags['key_present'])),
    Rule('checksum_key', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('reserved', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
)
