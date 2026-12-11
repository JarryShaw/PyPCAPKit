# -*- coding: utf-8 -*-
"""The TCP options and Multipath TCP subtypes with no per-entry handler (#3008).

The ``tcp-option`` and ``tcp-mptcp`` families of
:file:`examples/generators/option_families/tcp.py`. Each code reaches the generic
reader, :meth:`TCP._read_mode_donone
<pcapkit.protocols.transport.tcp.protocol.TCP._read_mode_donone>` or
:meth:`TCP._read_mptcp_unknown <pcapkit.protocols.transport.tcp.protocol.TCP._read_mptcp_unknown>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class TCPCodesTests(_ledger.CodesLedger):
    """TCP option kinds and Multipath TCP subtypes."""

    FAMILY_MODULE = 'tcp'

    UNDISSECTED = {
        'tcp-option': (
            'SCPS_Capabilities',
            'Selective_Negative_Acknowledgements',
            'Record_Boundaries',
            'Corruption_experienced',
            'Encryption_Negotiation',
            'Accurate_ECN_Order_0',
            'Accurate_ECN_Order_1',
        ),
        'tcp-mptcp': (
            'MP_TCPRST',
        ),
    }
    FORMATLESS = {
        'tcp-option': {
            'Unassigned_25': 'IANA TCP Option Kind Numbers: Unassigned (released 2000-12-18)',
            'Reserved_31':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_32':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_33':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_70':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_76':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_77':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_78':
                'IANA TCP Option Kind Numbers: Reserved (known unauthorized use without proper IANA assignment)',
            'Reserved_173': 'IANA TCP Option Kind Numbers: Reserved',
            'RFC3692_style_Experiment_1': 'RFC 4727 section 7.3: RFC3692-style Experiment 1',
            'RFC3692_style_Experiment_2': 'RFC 4727 section 7.3: RFC3692-style Experiment 2',
        },
        'tcp-mptcp': {
            'Reserved_for_Private_Use': 'RFC 8684 section 7.2: Reserved for Private Use',
        },
    }
    WONTFIX = {
        'tcp-option': {
            'Skeeter': '#3042',
            'Bubba': '#3042',
            'Trailer_Checksum_Option': '#3042',
            'SNAP': '#3042',
            'TCP_Compression_Filter': '#3042',
        },
    }
