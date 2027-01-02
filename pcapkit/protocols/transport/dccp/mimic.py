# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DCCP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DCCP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.dccp.option import Option as Enum_Option
from pcapkit.protocols.transport.dccp.const import OPTION_LENGTHS
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: The engines' rules for :data:`~pcapkit.protocols.transport.dccp.const.OPTION_LENGTHS`, by option
#: type, as :func:`~pcapkit.utilities.conformance.check_length` reads them. Wireshark's
#: ``dissect_options`` flags another Length and reads on, but on a protocol tree an NDP Count of no
#: octet throws ``ReportedBoundsError`` from ``get_uint64_value``. ``dissect_dccp`` reads a
#: Reserved field set silently (``'reserved'``), as the hidden ``dccp.res1``, ``dccp.res2`` and
#: ``dccp.ack_res`` (:issue:`4323`).
MIMIC_RULES = RuleSet(
    Rule(Enum_Option.NDP_Count, MimicEngine.WIRESHARK, (OPTION_LENGTHS[Enum_Option.NDP_Count], True, (), (2,))),
    Rule('reserved', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
