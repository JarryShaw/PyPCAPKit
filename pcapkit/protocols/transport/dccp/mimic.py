# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DCCP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DCCP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.const.dccp.option import Option as Enum_Option
from pcapkit.protocols.transport.dccp.const import OPTION_LENGTHS
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: The engines' rules for :data:`~pcapkit.protocols.transport.dccp.const.OPTION_LENGTHS`, by option
#: type, as :func:`~pcapkit.utilities.conformance.check_length` reads them. Wireshark's
#: ``dissect_options`` flags another Length and reads on, but on a protocol tree an NDP Count of no
#: octet throws ``ReportedBoundsError`` from ``get_uint64_value``.
MIMIC_RULES = RuleSet(
    Rule(Enum_Option.NDP_Count, 'wireshark', (OPTION_LENGTHS[Enum_Option.NDP_Count], True, (), (2,))),
)
