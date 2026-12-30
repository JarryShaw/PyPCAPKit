# -*- coding: utf-8 -*-
"""Mimic Mode Tables for NTP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for NTP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES', 'NTP_MIMIC_ACCEPT']

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of the NTP family breaking a rule; any other engine
#: is as unset there, as the NTP page's Mimic Mode table says.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.ntp.const` (:issue:`4338`).
NTP_MIMIC_ACCEPT = {
    'mode': frozenset({'wireshark', 'dpkt', 'scapy'}),
    'reference_id': frozenset({'wireshark', 'dpkt', 'scapy'}),
    'extension_short': frozenset({'scapy'}),
    'extension_unaligned': frozenset({'scapy'}),
    'control': frozenset({'wireshark', 'scapy'}),
}

#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of :data:`NTP_MIMIC_ACCEPT` (:issue:`4198`).
MIMIC_RULES = RuleSet(*(Rule(site, engines, 'accept') for site, engines in NTP_MIMIC_ACCEPT.items() if engines),
                       empty=(site for site, engines in NTP_MIMIC_ACCEPT.items() if not engines))
