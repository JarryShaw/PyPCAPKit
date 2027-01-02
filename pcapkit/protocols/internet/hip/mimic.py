# -*- coding: utf-8 -*-
"""Mimic Mode Tables for HIP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for HIP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, on a parameter breaking a rule. The sites are an ``ENCRYPTED``
#: cipher other than the ``HIP_CIPHER`` suite's (``'cipher'``), and an ID list past
#: :data:`~pcapkit.protocols.internet.hip.const.ID_LIST_LIMIT` (``'id_list'``), neither of which
#: Wireshark's ``dissect_hip_tlv`` (:file:`dissectors/packet-hip.c`) checks; ``'id_list_kept'`` lays such
#: a list out, and ``'parameter_length'`` reads a parameter whose Length disagrees with its fields
#: (:ref:`mimic-mode-hip`).
MIMIC_RULES = RuleSet(
    Rule('cipher', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('id_list', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # The IDs of such a list past the limit, which ``dissect_hip_tlv`` lists among the rest.
    Rule('id_list_kept', MimicEngine.WIRESHARK, Verdict.WHOLE),
    # A parameter whose Length disagrees with its fields, as ``OptionField`` asks of it: read silently, as
    # ``dissect_hip_common`` steps over each parameter by its Length and ``dissect_hip_tlv`` checks that of
    # none the list reports (#3296).
    Rule('parameter_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
