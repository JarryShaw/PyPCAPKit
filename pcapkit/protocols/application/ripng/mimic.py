# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RIPng
=================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RIPng, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark
#: reads silently a value breaking a rule
#: :class:`~pcapkit.protocols.application.ripng.protocol.RIPng` checks. DPKT and
#: Scapy, left out, are as unset, as its Mimic Mode table says.
MIMIC_RULES = RuleSet(
    Rule('reserved', 'wireshark', 'accept'),
    Rule('prefix_len', 'wireshark', 'accept'),
    Rule('metric', 'wireshark', 'accept'),
    Rule('next_hop', 'wireshark', 'accept'),
)
