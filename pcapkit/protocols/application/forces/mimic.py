# -*- coding: utf-8 -*-
"""Mimic Mode Tables for ForCES
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for ForCES, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.protocols.application.forces.const import _WIRESHARK_OPER_TLVS, _WIRESHARK_TLVS
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine (:ref:`mimic-mode-forces`). Wireshark's
#: ``dissect_forces`` (:file:`dissectors/packet-forces.c`) reads silently a
#: message breaking a rule, and flags a TLV or an OPER-TLV of a type it does not
#: name. DPKT and Scapy do not dissect ForCES.
MIMIC_RULES = RuleSet(
    Rule('forces', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A type RFC 5810 allows and Wireshark flags, warned of and built (#3354).
    Rule('tlv_type', MimicEngine.WIRESHARK, Verdict.FLAG, when=lambda code: code not in _WIRESHARK_TLVS),
    Rule('oper_tlv_type', MimicEngine.WIRESHARK, Verdict.FLAG, when=lambda oper: oper not in _WIRESHARK_OPER_TLVS),
)
