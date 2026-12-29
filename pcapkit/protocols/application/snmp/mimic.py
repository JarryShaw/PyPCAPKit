# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SNMP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SNMP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Iterable, Mapping

    from pcapkit.utilities.conformance import Verdict

__all__ = []


def _rules(table: 'Mapping[str, Mapping[str, Verdict]]', empty: 'Iterable[str]' = ()) -> 'RuleSet':
    """A member's verdicts, given as its ``const`` module's ``{site: {engine:
    verdict}}`` table, as the :class:`~pcapkit.utilities.conformance.RuleSet` its
    ``_mimic`` holds for :func:`~pcapkit.utilities.conformance.engine_verdict`: a
    site with no engine, and each of ``empty``, a base's site the member reads with
    no record, is declared empty."""
    return RuleSet(*(Rule(site, engine, verdict) for site, engines in table.items()
                     for engine, verdict in engines.items()),
                   empty=(*(site for site, engines in table.items() if not engines), *empty))
