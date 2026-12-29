# -*- coding: utf-8 -*-
"""Mimic Mode Tables for L2TPv3
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for L2TPv3, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts on a message breaking a rule.
#: The sites are a control message's ``T``, ``L`` or ``S`` bit clear
#: (``'control_bits'``), and a data message's zero Session ID over UDP
#: (``'session_id'``). Wireshark reads each unchecked
#: (:file:`dissectors/packet-l2tp.c`), and DPKT and Scapy are as unset
#: (:ref:`mimic-mode-l2tpv3`).
MIMIC_RULES = RuleSet(
    Rule('control_bits', 'wireshark', 'accept'),
    Rule('session_id', 'wireshark', 'accept'),
)
