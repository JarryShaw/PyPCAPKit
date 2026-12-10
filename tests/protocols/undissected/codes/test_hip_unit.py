# -*- coding: utf-8 -*-
"""The HIP parameters with no per-entry handler (#3008).

The ``hip-parameter`` family of :file:`examples/generators/option_families/hip.py`. Each
code reaches the generic reader, :meth:`HIP._read_param_unassigned
<pcapkit.protocols.internet.hip.protocol.HIP._read_param_unassigned>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class HIPCodesTests(_ledger.CodesLedger):
    """HIP parameter types."""

    FAMILY_MODULE = 'hip'

    UNDISSECTED = {
        'hip-parameter': (
            'RELAYED_ADDRESS',
            'MAPPED_ADDRESS',
            'PEER_PERMISSION',
            'CANDIDATE_PRIORITY',
            'NOMINATE',
        ),
    }
    FORMATLESS = {
        'hip-parameter': {
            'Unassigned_512': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_578': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_609': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_931': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_933': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_935': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_65499': 'IANA HIP Parameter Types: Unassigned',
            'Unassigned_65501': 'IANA HIP Parameter Types: Unassigned',
        },
    }
