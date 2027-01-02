# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNAP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNAP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: The OUIs other than ``00-00-00`` under which each engine reads the PID as an
#: EtherType: Cisco's ``00-00-F8`` under ``wireshark``, as ``dissect_snap``
#: reads it (:ref:`mimic-mode-snap`).
MIMIC_RULES = RuleSet(
    Rule('pid', MimicEngine.WIRESHARK, frozenset({0x0000F8})),
)
