# -*- coding: utf-8 -*-
"""Mimic Mode Tables for NNTP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for NNTP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: What each engine does with a line breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_nntp`` (:file:`dissectors/packet-nntp.c`) checks none of
#: the rules, and neither DPKT nor Scapy dissects NNTP (:ref:`mimic-mode-nntp`).
MIMIC_RULES = RuleSet(
    Rule('nntp', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
