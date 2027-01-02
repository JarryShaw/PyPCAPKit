# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine. The sites are an error :rfc:`2675#section-3`
#: has a receiver detect (``'jumbogram'``), which Wireshark's ``dissect_ipv6``,
#: ``dissect_opt_jumbo`` and ``dissect_fraghdr`` flag, and DPKT's
#: ``IP6.unpack`` and Scapy's ``IPv6.extract_padding`` check none of; and a
#: Payload Length of 0 beside a Next Header but 0 or 59 (``'empty'``), which
#: :rfc:`8200#section-3` allows and Wireshark flags; the rest choose a layout, as
#: their comments say (:ref:`mimic-mode-ipv6`).
MIMIC_RULES = RuleSet(
    Rule('jumbogram', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('empty', MimicEngine.WIRESHARK, Verdict.FLAG),
    # A Payload Length or Jumbo Payload Length past the octets on the wire, which Wireshark flags
    # against the framing length (#3531).
    Rule('framing', MimicEngine.WIRESHARK, Verdict.FRAMED),
    # A capture cut inside a jumbogram's option on its own, which tshark 5.0.1 flags as lacking one
    # (#3870).
    Rule('jumbo_cut', MimicEngine.WIRESHARK, Verdict.MISSING),
    # A Fragment header beside a jumbogram, which Wireshark's ``dissect_fraghdr`` flags only where the
    # Jumbo Payload Length alone sizes the packet.
    Rule('jumbo_fragment', MimicEngine.WIRESHARK, Verdict.SIZED),
    # The header an Authentication Header's ICV covers, as Scapy's ``zero_mutable_fields`` gives it on
    # receipt (:ref:`mimic-mode-ah`).
    Rule('ah_input', MimicEngine.SCAPY, Verdict.ZERO_MUTABLE_FIELDS),
)
