# -*- coding: utf-8 -*-
"""Mimic Mode Tables for the Internet Layer
==============================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for the Internet Layer, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_EXTENSION_PLACEMENT']


#: Each engine's verdict on an IPv6 extension header met where :rfc:`8200` does
#: not place it, keyed by where it is met: behind another extension header
#: (``'extension'``), or named by a carrier other than IPv6, as IPv4
#: (``'carrier'``). It holds a Hop-by-Hop Options header, which
#: :rfc:`8200#section-4.1` allows only immediately after an IPv6 header: met by
#: :meth:`IPv6._decode_next_layer
#: <pcapkit.protocols.internet.ipv6.protocol.IPv6._decode_next_layer>` behind
#: another extension header, or named by IPv4, where neither DPKT nor Scapy reads
#: one (:issue:`3975`).
MIMIC_EXTENSION_PLACEMENT = RuleSet(
    Rule('extension', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('extension', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('carrier', MimicEngine.WIRESHARK, Verdict.FLAG),
)
