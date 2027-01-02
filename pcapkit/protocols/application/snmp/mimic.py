# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMP
================================

:envvar:`PCAPKIT_MIMIC`'s verdict table for the SNMP family, from which each
member builds its :class:`~pcapkit.utilities.conformance.RuleSet`, and the engine
fact its sites turn on.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from typing import Iterable, Mapping

    from pcapkit.utilities.conformance import Site

__all__ = ['SNMP_MIMIC', 'SNMP_WIRESHARK_INT64']

#: What each engine :data:`~pcapkit.utilities.config.MIMIC` names does with a PDU
#: breaking the rule a site names; an engine left out is as unset there, as the
#: SNMPv2c page's Mimic Mode table says. SNMPv3 drops Scapy's, which has no SNMPv3
#: dissector.
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.snmp.const` (:issue:`4338`).
SNMP_MIMIC = {
    'definite': {MimicEngine.SCAPY: Verdict.REFUSE},
    'primitive': {MimicEngine.SCAPY: Verdict.REFUSE},
    'integer': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'integer_long': {MimicEngine.SCAPY: Verdict.ACCEPT},
    'bound': {MimicEngine.SCAPY: Verdict.ACCEPT},
    'integer32': {MimicEngine.SCAPY: Verdict.ACCEPT},
    'range': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'range_long': {MimicEngine.SCAPY: Verdict.ACCEPT},
    'string': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'address': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.REFUSE},
    'oid': {MimicEngine.WIRESHARK: Verdict.ACCEPT, MimicEngine.SCAPY: Verdict.ACCEPT},
    'oid_name': {MimicEngine.SCAPY: Verdict.ACCEPT},
}  # type: dict[str, dict[MimicEngine, Verdict]]
#: The octets of a 64-bit integer, which Wireshark reads an INTEGER into, an
#: unsigned one with a ninth, leading zero; the ``_long`` sites of
#: :data:`SNMP_MIMIC` are those past it.
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.snmp.const` as ``SNMP_MIMIC_INT64`` (:issue:`4338`).
SNMP_WIRESHARK_INT64 = 8


def _rules(table: Mapping[str, Mapping[MimicEngine, Verdict]], empty: Iterable[str] = ()) -> RuleSet:
    """A member's verdicts, given as its ``{site: {engine: verdict}}`` table, as
    the :class:`~pcapkit.utilities.conformance.RuleSet` its
    ``_mimic`` holds for :func:`~pcapkit.utilities.conformance.engine_verdict`: a
    site with no engine, and each of ``empty``, a base's site the member reads with
    no record, is declared empty."""
    return RuleSet(*(Rule(site, engine, verdict) for site, engines in table.items()
                     for engine, verdict in engines.items()),
                   empty=(*(site for site, engines in table.items() if not engines), *empty))


def _integer_site(table: RuleSet, octets: bytes) -> Site:
    """The site of ``table`` for a PDU's request-id or error-index, by the octets
    Wireshark reads: ``'integer'`` where it reads them, up to
    :data:`SNMP_WIRESHARK_INT64`, or one more, a leading zero; ``'integer_long'``
    past that, which it flags."""
    fits = len(octets) <= SNMP_WIRESHARK_INT64 or (len(octets) == SNMP_WIRESHARK_INT64 + 1 and octets[0] == 0)
    return table.integer if fits else table.integer_long


def _range_site(table: RuleSet, octets: bytes, *, signed: bool) -> Site:
    """The site of ``table`` for a Counter32, TimeTicks, Counter64 or Unsigned32, by
    the octets Wireshark reads.

    Args:
        table: The member's table.
        octets: Its content octets.
        signed: Whether Wireshark reads it into a signed 64-bit field, as it
            does an Unsigned32, the tag of Gauge32.

    Returns:
        ``'range'`` where Wireshark decodes it, in up to
        :data:`SNMP_WIRESHARK_INT64` octets, or one more, a leading zero,
        unsigned; ``'range_long'`` otherwise.

    """
    if len(octets) <= SNMP_WIRESHARK_INT64 or (not signed and len(octets) == SNMP_WIRESHARK_INT64 + 1
                                               and octets[0] == 0):
        return table.range
    return table.range_long
