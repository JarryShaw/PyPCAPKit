# -*- coding: utf-8 -*-
"""The DCCP options with no per-entry handler (#3008).

The ``dccp-option`` family of :file:`examples/generators/option_families/dccp.py`. Each
code reaches the generic reader, :meth:`DCCP._read_opt_unassigned
<pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_unassigned>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class DCCPCodesTests(_ledger.CodesLedger):
    """DCCP option types."""

    FAMILY_MODULE = 'dccp'

    UNDISSECTED = {
        'dccp-option': (
            'Quick_Start_Response',
            'Multipath',
        ),
    }
    FORMATLESS = {
        'dccp-option': {
            'Reserved_for_experimental_and_testing_use':
                'RFC 4340 section 19.3: Reserved for experimental and testing use',
            'Unassigned_127': 'IANA DCCP Option Types: Unassigned',
        },
    }
