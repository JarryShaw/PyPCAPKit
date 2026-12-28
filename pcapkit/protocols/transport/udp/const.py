# -*- coding: utf-8 -*-
"""constants for UDP datagrams

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = []  # type: list[str]

#: Each site's verdicts on a datagram breaking a rule.
#: The one site is a Length below its header length 8 (``'length'``), which
#: Wireshark flags as ``ei_udp_length_bad`` and DPKT and Scapy read silently
#: (:ref:`mimic-mode-udp`).
_MIMIC_RULES = RuleSet(
    Rule('length', 'wireshark', 'flag'),
    Rule('length', ('dpkt', 'scapy'), 'accept'),
)
