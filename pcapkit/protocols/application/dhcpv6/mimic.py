# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DHCPv6
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DHCPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.dhcpv6.const import DHCPV6_MIMIC_ACCEPT, DHCPV6_MIMIC_FLAG
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of
#: :data:`~pcapkit.protocols.application.dhcpv6.const.DHCPV6_MIMIC_ACCEPT`, and ``'flag'`` for those
#: of :data:`~pcapkit.protocols.application.dhcpv6.const.DHCPV6_MIMIC_FLAG` (:issue:`4198`).
MIMIC_RULES = RuleSet(
    *(Rule(site, engines, 'accept') for site, engines in DHCPV6_MIMIC_ACCEPT.items() if engines),
    *(Rule(site, engines, 'flag') for site, engines in DHCPV6_MIMIC_FLAG.items() if engines),
    empty=(site for site in (*DHCPV6_MIMIC_ACCEPT, *DHCPV6_MIMIC_FLAG)
           if not DHCPV6_MIMIC_ACCEPT.get(site) and not DHCPV6_MIMIC_FLAG.get(site)),
)
