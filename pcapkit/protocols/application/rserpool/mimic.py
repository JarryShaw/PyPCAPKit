# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RSerPool
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RSerPool, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: What each engine does with a message breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_asap`` and ``dissect_enrp``
#: (:file:`dissectors/packet-asap.c`, :file:`dissectors/packet-enrp.c`) check
#: none of the rules, and neither DPKT nor Scapy dissects ASAP or ENRP
#: (:ref:`mimic-mode-rserpool`).
MIMIC_RULES = RuleSet(
    Rule('rserpool', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
