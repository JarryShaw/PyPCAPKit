# -*- coding: utf-8 -*-
"""The DHCPv6 options with no per-entry handler (#3008).

The ``dhcpv6-option`` family of :file:`examples/generators/option_families/dhcpv6.py`.
Each code reaches the generic reader, :meth:`DHCPv6._read_opt_unknown
<pcapkit.protocols.application.dhcpv6.protocol.DHCPv6._read_opt_unknown>`, and a
specification lays out none of them (#3601).

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class DHCPv6CodesTests(_ledger.CodesLedger):
    """DHCPv6 option codes."""

    FAMILY_MODULE = 'dhcpv6'

    UNDISSECTED = {
        'dhcpv6-option': (),
    }
    FORMATLESS = {
        'dhcpv6-option': {
            'Reserved_0': 'IANA DHCPv6 Option Codes: Reserved',
            'Unassigned_10': 'IANA DHCPv6 Option Codes: Unassigned',
            'Unassigned_35': 'IANA DHCPv6 Option Codes: Unassigned',
        },
    }
