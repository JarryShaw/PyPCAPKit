# -*- coding: utf-8 -*-
"""Mimic Mode Tables for Shim6
=================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for Shim6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine (:ref:`mimic-mode-shim6`).
MIMIC_RULES = RuleSet(
    # A payload extension header whose Hdr Ext Len is not ``0``.
    Rule('payload', 'wireshark', 'accept'),
    # A Shim6 header read behind a version other than 6, as IPv4, which Wireshark
    # alone reads (#3968).
    Rule('shim6', 'wireshark', 'accept'),
)
