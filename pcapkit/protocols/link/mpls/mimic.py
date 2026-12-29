# -*- coding: utf-8 -*-
"""Mimic Mode Tables for MPLS
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for MPLS, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts on a label stack breaking a rule.
#: The sites are any entry (``'stack'``), which every engine reads silently;
#: label 13 with S clear, or a second Generic Associated Channel Label
#: (``'label_13'``), which Wireshark flags; and a Generic Associated Channel
#: Label off the bottom (``'gal_off_bottom'``), which :rfc:`6423#section-3`
#: allows but Wireshark flags (:ref:`mimic-mode-mpls`).
MIMIC_RULES = RuleSet(
    Rule('stack', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('label_13', 'wireshark', 'flag'),
    Rule('label_13', ('dpkt', 'scapy'), 'accept'),
    Rule('gal_off_bottom', 'wireshark', 'flag'),
)
