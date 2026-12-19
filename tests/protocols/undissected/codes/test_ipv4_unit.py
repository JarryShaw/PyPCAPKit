# -*- coding: utf-8 -*-
"""The IPv4 options with no per-entry handler (#3008).

The ``ipv4-option`` family of :file:`examples/generators/option_families/ipv4.py`. Each
code reaches the generic reader, :meth:`IPv4._read_opt_unassigned
<pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_unassigned>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class IPv4CodesTests(_ledger.CodesLedger):
    """IPv4 option numbers."""

    FAMILY_MODULE = 'ipv4'

    UNDISSECTED = {
        'ipv4-option': (
            'CIPSO',
            'EIP',
            'ADDEXT',
            'SDB',
            'UMP',
        ),
    }
    FORMATLESS = {
        'ipv4-option': {
            'Unassigned_150': 'IANA IP Option Numbers: Unassigned (Released 18 October 2005)',
        },
    }
    WONTFIX = {
        'ipv4-option': {
            'ZSU': '#3041: no published format',
            'ENCODE': '#3041: no published format',
            'EXP_30': '#3041: no published format',
            'EXP_94': '#3041: no published format',
            'VISA': '#3041: no published format',
            'IMITD': '#3041: no published format',
            'DPS': '#3041: no published format',
            'EXP_158': '#3041: no published format',
            'FINN': '#3041: no published format',
            'EXP_222': '#3041: no published format',
        },
    }
