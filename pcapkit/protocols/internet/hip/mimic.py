# -*- coding: utf-8 -*-
"""Mimic Mode Tables for HIP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for HIP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, by engine, on a parameter breaking a rule. The sites are an ``ENCRYPTED``
#: cipher other than the ``HIP_CIPHER`` suite's (``'cipher'``), and an ID list past
#: :data:`~pcapkit.protocols.internet.hip.const.ID_LIST_LIMIT` (``'id_list'``), neither of which
#: Wireshark's ``dissect_hip_tlv`` (:file:`dissectors/packet-hip.c`) checks (:ref:`mimic-mode-hip`).
MIMIC_RULES = RuleSet(
    Rule('cipher', 'wireshark', 'accept'),
    Rule('id_list', 'wireshark', 'accept'),
)
