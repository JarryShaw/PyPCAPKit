# -*- coding: utf-8 -*-
"""Mimic Mode Tables for Shim6
=================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for Shim6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine (:ref:`mimic-mode-shim6`).
MIMIC_RULES = RuleSet(
    # A payload extension header whose Hdr Ext Len is not ``0``.
    Rule('payload', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A Shim6 header read behind a version other than 6, as IPv4, which Wireshark
    # alone reads (#3968).
    Rule('shim6', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
