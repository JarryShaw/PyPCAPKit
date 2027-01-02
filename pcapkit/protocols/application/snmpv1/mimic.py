# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMPv1
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNMPv1, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.application.snmp.mimic import _rules
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Verdict

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import RuleSet, Site

__all__ = ['MIMIC_RULES', 'SNMPV1_MIMIC', 'SNMPV1_WIRESHARK_INT64']

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a value
#: breaking the rule a site names; an engine left out is as unset there, as the
#: SNMPv1 page's Mimic Mode table says.
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.snmpv1.const` (:issue:`4338`).
SNMPV1_MIMIC = {
    'definite': {MimicEngine.SCAPY: Verdict.REFUSE},
    'primitive': {MimicEngine.SCAPY: Verdict.REFUSE},
    'zero': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'range': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'range_long': {MimicEngine.SCAPY: Verdict.ACCEPT},
    'range_ts': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'range_ts_sign': {MimicEngine.SCAPY: Verdict.ACCEPT},
    'address': {MimicEngine.SCAPY: Verdict.REFUSE},
}  # type: dict[str, dict[MimicEngine, Verdict]]
#: The octets of a 64-bit integer, which Wireshark reads a Counter, Gauge or
#: TimeTicks into, an unsigned one with a ninth, leading zero; the ``range`` sites
#: of :data:`SNMPV1_MIMIC` turn on it.
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.snmpv1.const` as ``SNMPV1_MIMIC_INT64`` (:issue:`4338`).
SNMPV1_WIRESHARK_INT64 = 8


#: Each site's verdicts, as :data:`SNMPV1_MIMIC` has them,
#: and the base's sites it reads with no record.
MIMIC_RULES = _rules(SNMPV1_MIMIC, empty=('integer', 'integer32', 'integer_long', 'oid', 'oid_name', 'string'))


def _range_site(table: RuleSet, octets: bytes, *, timestamp: bool = False, gauge: bool = False) -> Site:
    """The site of ``table`` for a Counter, Gauge or TimeTicks, by the octets Wireshark reads.

    Args:
        table: The member's table.
        octets: Its content octets.
        timestamp: Whether it is the Trap-PDU's time-stamp, rather than a
            variable binding's value.
        gauge: Whether the value is a Gauge.

    Returns:
        For a variable binding's value, ``'range'`` where Wireshark decodes it,
        in up to :data:`SNMPV1_WIRESHARK_INT64` octets, or one more, a leading
        zero, for a Counter or TimeTicks, which it reads unsigned;
        ``'range_long'`` otherwise. For the time-stamp, ``'range_ts_sign'`` where
        Wireshark reads its octets as a negative 64-bit integer, and
        ``'range_ts'`` otherwise.

    """
    fits = len(octets) <= SNMPV1_WIRESHARK_INT64 or (len(octets) == SNMPV1_WIRESHARK_INT64 + 1 and octets[0] == 0)
    if timestamp:
        negative = fits and int.from_bytes(octets, 'big') >> (8 * SNMPV1_WIRESHARK_INT64 - 1) == 1
        return table.range_ts_sign if negative else table.range_ts
    if len(octets) <= SNMPV1_WIRESHARK_INT64 or (fits and not gauge):
        return table.range
    return table.range_long
