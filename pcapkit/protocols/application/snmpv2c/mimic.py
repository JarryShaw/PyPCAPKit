# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMPv2c
===================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNMPv2c, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.snmp.const import SNMP_MIMIC
from pcapkit.protocols.application.snmp.mimic import _rules

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC` has them.
MIMIC_RULES = _rules(SNMP_MIMIC)
