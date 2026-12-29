# -*- coding: utf-8 -*-
"""Mimic Mode Tables for UDP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for UDP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts on a datagram breaking a rule.
#: The one site is a Length below its header length 8 (``'length'``), which
#: Wireshark flags as ``ei_udp_length_bad`` and DPKT and Scapy read silently
#: (:ref:`mimic-mode-udp`).
MIMIC_RULES = RuleSet(
    Rule('length', 'wireshark', 'flag'),
    Rule('length', ('dpkt', 'scapy'), 'accept'),
)
