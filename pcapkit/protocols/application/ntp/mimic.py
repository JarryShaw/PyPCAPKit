# -*- coding: utf-8 -*-
"""Mimic Mode Tables for NTP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for NTP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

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
    'mode': frozenset({MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY}),
    'reference_id': frozenset({MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY}),
    'extension_short': frozenset({MimicEngine.SCAPY}),
    'extension_unaligned': frozenset({MimicEngine.SCAPY}),
    'control': frozenset({MimicEngine.WIRESHARK, MimicEngine.SCAPY}),
}

#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of :data:`NTP_MIMIC_ACCEPT` (:issue:`4198`).
MIMIC_RULES = RuleSet(*(Rule(site, engines, Verdict.ACCEPT) for site, engines in NTP_MIMIC_ACCEPT.items() if engines),
                       empty=(site for site, engines in NTP_MIMIC_ACCEPT.items() if not engines))
