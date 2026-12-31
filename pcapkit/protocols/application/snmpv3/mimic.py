# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMPv3
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNMPv3, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.snmp.mimic import SNMP_MIMIC, _rules
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Verdict

__all__ = ['MIMIC_RULES', 'SNMPV3_MIMIC']

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
#: message breaking the rule a site of its own names; an engine left out is as
#: unset there, as the SNMPv3 page's Mimic Mode table says. The PDU's sites are
#: those of :data:`~pcapkit.protocols.application.snmp.mimic.SNMP_MIMIC`, but
#: Scapy's, which has no SNMPv3 dissector.
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.snmpv3.const` (:issue:`4338`).
SNMPV3_MIMIC = {
    'flags_size': {},
    'reserved': {MimicEngine.WIRESHARK: Verdict.ACCEPT},
    'level': {MimicEngine.WIRESHARK: Verdict.ACCEPT},
    'privacy': {MimicEngine.WIRESHARK: Verdict.ACCEPT},
    'reportable': {MimicEngine.WIRESHARK: Verdict.ACCEPT},
    'user_name': {},
}  # type: dict[str, dict[MimicEngine, Verdict]]

#: Each site's verdicts, ``{site: {engine: verdict}}``, which
#: :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` reads as
#: :class:`~pcapkit.utilities.conformance.RuleSet`: those of
#: :data:`SNMPV3_MIMIC`, and the PDU's of
#: :data:`~pcapkit.protocols.application.snmp.mimic.SNMP_MIMIC` but Scapy's,
#: with Wireshark flagging an empty msgUserName, which :rfc:`3414#section-2.4`
#: allows (:issue:`4198`).
_SNMPV3_MIMIC = {
    **{site: {engine: verdict for engine, verdict in engines.items() if engine != MimicEngine.SCAPY}
       for site, engines in SNMP_MIMIC.items()},
    **SNMPV3_MIMIC,
    'user_name_empty': {MimicEngine.WIRESHARK: Verdict.FLAG},
}  # type: dict[str, dict[MimicEngine, Verdict]]


#: Each site's verdicts, those of :data:`SNMPV3_MIMIC` and the PDU's of
#: :data:`~pcapkit.protocols.application.snmp.mimic.SNMP_MIMIC` but Scapy's,
#: with Wireshark flagging an empty msgUserName.
MIMIC_RULES = _rules(_SNMPV3_MIMIC)
