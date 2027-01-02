# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IMAP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IMAP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: What each engine does with a message breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_imap`` (:file:`dissectors/packet-imap.c`) checks none of
#: the rules, and neither DPKT nor Scapy dissects IMAP (:ref:`mimic-mode-imap`).
MIMIC_RULES = RuleSet(
    Rule('imap', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
