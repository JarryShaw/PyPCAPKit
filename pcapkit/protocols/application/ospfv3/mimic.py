# -*- coding: utf-8 -*-
"""Mimic Mode Tables for OSPFv3
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for OSPFv3, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, and
#: :ref:`mimic-mode-ospfv3` lists.
MIMIC_RULES = RuleSet(
    # A checksum over IPv4's pseudo-header, where IPv6's alone defines it, as Wireshark's
    # dissectors sum the IPv4 addresses in its place (#4160, #4175).
    Rule('ipv4_pseudo', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
