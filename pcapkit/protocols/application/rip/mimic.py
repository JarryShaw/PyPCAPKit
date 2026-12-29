# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RIP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RIP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark and
#: Scapy read silently a value breaking a rule RIPv1 or RIPv2 checks, and Wireshark
#: flags an entry of a family it does not know, and a message it marks malformed,
#: RIPng's among them. DPKT, left out, is as unset, as the Mimic Mode tables say.
MIMIC_RULES = RuleSet(
    Rule('update_reserved', ('wireshark', 'scapy'), 'accept'),
    Rule('flush', ('wireshark', 'scapy'), 'accept'),
    Rule('entries', ('wireshark', 'scapy'), 'accept'),
    Rule('reserved', ('wireshark', 'scapy'), 'accept'),
    Rule('payload', ('wireshark', 'scapy'), 'accept'),
    Rule('entry_reserved', ('wireshark', 'scapy'), 'accept'),
    Rule('metric', ('wireshark', 'scapy'), 'accept'),
    Rule('next_hop', ('wireshark', 'scapy'), 'accept'),
    Rule('auth_reserved', ('wireshark', 'scapy'), 'accept'),
    Rule('trailer', ('wireshark', 'scapy'), 'accept'),
    Rule('auth_data_len', ('wireshark', 'scapy'), 'accept'),
    Rule('family', 'wireshark', 'flag'),
    Rule('malformed', 'wireshark', 'flag'),
)
