# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IGMPv3
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IGMPv3, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, on a Report whose group records run past its
#: message (:ref:`mimic-mode-igmpv3`). Wireshark's ``dissect_igmp_v3_report``
#: (:file:`dissectors/packet-igmp.c`) refuses one where the field the data does
#: not hold whole ends past the message, and Scapy 2.8.0's ``IGMPv3_MR`` reads
#: and builds it silently.
MIMIC_RULES = RuleSet(
    Rule('past', 'wireshark', 'refuse', when=lambda beyond: beyond),
    Rule('past', 'scapy', 'accept'),
)
