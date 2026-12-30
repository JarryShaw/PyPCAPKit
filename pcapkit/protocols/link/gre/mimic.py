# -*- coding: utf-8 -*-
"""Mimic Mode Tables for GRE
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for GRE, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']

#: Each engine's verdict on a Reserved0 bit set but for bits 1 and 8, or a
#: Reserved1 bit (``'reserved'``), which each reads silently: ``dissect_gre`` as
#: ``gre.flags.strict_source_route``, ``gre.flags.recursion_control``,
#: ``gre.flags.reserved`` and ``gre.offset``, with no expert info, DPKT's ``GRE``
#: within ``flags`` and as ``off``, and Scapy 2.8.0's as ``strict_route_source``,
#: ``recursion_control``, ``flags`` and ``offset`` (:ref:`mimic-mode-gre`).
MIMIC_RULES = RuleSet(
    Rule('reserved', ('wireshark', 'dpkt', 'scapy'), 'accept'),
)
