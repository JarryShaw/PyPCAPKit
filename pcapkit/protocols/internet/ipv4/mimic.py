# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv4
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv4, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, on a value IPv4 reads on. The sites are a
#: Total Length below the header length, but 0 (``'trailer'``), and of 0 (``'tso'``); a
#: route option's pointer below 4 (``'route_pointer'``), which Wireshark flags,
#: or inside an address (``'route_boundary'``); and a Timestamp pointer below 5
#: (``'ts_pointer'``), or inside an entry (``'ts_boundary'``)
#: (:ref:`mimic-mode-ipv4`).
MIMIC_RULES = RuleSet(
    Rule('trailer', ('dpkt', 'scapy'), 'accept'),
    Rule('tso', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('route_pointer', ('dpkt', 'scapy'), 'accept'),
    Rule('route_boundary', ('dpkt', 'scapy'), 'accept'),
    Rule('ts_pointer', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('ts_boundary', ('wireshark', 'dpkt', 'scapy'), 'accept'),
)
