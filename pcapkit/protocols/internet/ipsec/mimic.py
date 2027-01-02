# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPsec
=================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables shared by the IPsec family, AH and ESP, which
:func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, on what an AH or ESP Security Association
#: works out for a packet (:ref:`mimic-mode-ah`, :ref:`mimic-mode-esp`).
MIMIC_RULES = RuleSet(
    # The high-order 32 bits of an Extended Sequence Number, which Scapy's ``AuthAlgo.verify`` and
    # ``SecurityAssociation._decrypt_esp`` and ``_encrypt_esp`` (scapy/layers/ipsec.py) take as their
    # SA's ``esn`` for every packet, a construction given none included (#3265).
    Rule('esn', MimicEngine.SCAPY, Verdict.AS_IS),
)
