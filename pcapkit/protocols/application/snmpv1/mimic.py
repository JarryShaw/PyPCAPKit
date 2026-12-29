# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMPv1
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNMPv1, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.snmp.mimic import _rules
from pcapkit.protocols.application.snmpv1.const import SNMPV1_MIMIC

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as :data:`~pcapkit.protocols.application.snmpv1.const.SNMPV1_MIMIC` has them,
#: and the base's sites it reads with no record.
MIMIC_RULES = _rules(SNMPV1_MIMIC, empty=('integer', 'integer32', 'integer_long', 'oid', 'oid_name', 'string'))
