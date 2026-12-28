# -*- coding: utf-8 -*-
"""constants for IPv4 protocol

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine, on a value IPv4 reads on. The sites are a
#: Total Length below the header length, but 0 (``'trailer'``), and of 0 (``'tso'``); a
#: route option's pointer below 4 (``'route_pointer'``), which Wireshark flags,
#: or inside an address (``'route_boundary'``); and a Timestamp pointer below 5
#: (``'ts_pointer'``), or inside an entry (``'ts_boundary'``)
#: (:ref:`mimic-mode-ipv4`).
_MIMIC_RULES = RuleSet(
    Rule('trailer', ('dpkt', 'scapy'), 'accept'),
    Rule('tso', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('route_pointer', ('dpkt', 'scapy'), 'accept'),
    Rule('route_boundary', ('dpkt', 'scapy'), 'accept'),
    Rule('ts_pointer', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('ts_boundary', ('wireshark', 'dpkt', 'scapy'), 'accept'),
)
