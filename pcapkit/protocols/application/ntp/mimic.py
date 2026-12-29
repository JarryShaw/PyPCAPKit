# -*- coding: utf-8 -*-
"""Mimic Mode Tables for NTP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for NTP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.ntp.const import NTP_MIMIC_ACCEPT
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of :data:`~pcapkit.protocols.application.ntp.const.NTP_MIMIC_ACCEPT`
#: (:issue:`4198`).
MIMIC_RULES = RuleSet(*(Rule(site, engines, 'accept') for site, engines in NTP_MIMIC_ACCEPT.items() if engines),
                       empty=(site for site, engines in NTP_MIMIC_ACCEPT.items() if not engines))
