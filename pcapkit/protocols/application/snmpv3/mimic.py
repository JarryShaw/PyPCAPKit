# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMPv3
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNMPv3, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.snmp.mimic import _rules
from pcapkit.protocols.application.snmpv3.const import _SNMPV3_MIMIC

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, those of
#: :data:`~pcapkit.protocols.application.snmpv3.const.SNMPV3_MIMIC` and the PDU's
#: of :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC` but Scapy's,
#: with Wireshark flagging an empty msgUserName.
MIMIC_RULES = _rules(_SNMPV3_MIMIC)
