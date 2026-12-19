# -*- coding: utf-8 -*-
"""The IPv6 options and routing types with no per-entry handler (#3008).

The ``hopopt-option``, ``ipv6-opts-option``, ``ipv6-route-type`` and
``ipv6-route-srh-tlv`` families of :file:`examples/generators/option_families/ipv6.py`.
Each code reaches the generic reader: ``_read_opt_none`` of
:class:`~pcapkit.protocols.internet.hopopt.protocol.HOPOPT` or
:class:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts`, or
:meth:`IPv6_Route._read_data_type_none
<pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_none>` or
:meth:`IPv6_Route._read_srh_tlv_none
<pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_none>`.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class IPv6CodesTests(_ledger.CodesLedger):
    """IPv6 option types and routing types."""

    FAMILY_MODULE = 'ipv6'

    UNDISSECTED = {
        'hopopt-option': (
            'IOAM_Destination_Option_and_IOAM_Hop_by_Hop_Option_0x11',
            'AltMark',
            'Minimum_Path_MTU_Hop_by_Hop_Option',
            'IOAM_Destination_Option_and_IOAM_Hop_by_Hop_Option_0x31',
            'Deprecated',
            'Endpoint_Identification',
        ),
        'ipv6-opts-option': (
            'IOAM_Destination_Option_and_IOAM_Hop_by_Hop_Option_0x11',
            'AltMark',
            'Minimum_Path_MTU_Hop_by_Hop_Option',
            'IOAM_Destination_Option_and_IOAM_Hop_by_Hop_Option_0x31',
            'Deprecated',
            'Endpoint_Identification',
        ),
        'ipv6-route-type': (),
        'ipv6-route-srh-tlv': (),
    }
    FORMATLESS = {
        'hopopt-option': {
            'RFC3692_style_Experiment_0x1E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x3E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x5E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x7E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x9E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0xBE': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0xDE': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0xFE': 'RFC 4727 section 3.5: RFC3692-style Experiment',
        },
        'ipv6-opts-option': {
            'RFC3692_style_Experiment_0x1E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x3E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x5E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x7E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0x9E': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0xBE': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0xDE': 'RFC 4727 section 3.5: RFC3692-style Experiment',
            'RFC3692_style_Experiment_0xFE': 'RFC 4727 section 3.5: RFC3692-style Experiment',
        },
        'ipv6-route-type': {
            'RFC3692_style_Experiment_1': 'RFC 4727 section 3.6: RFC3692-style Experiment 1',
            'RFC3692_style_Experiment_2': 'RFC 4727 section 3.6: RFC3692-style Experiment 2',
            'Reserved_255': 'IANA IPv6 Routing Types: Reserved',
        },
        'ipv6-route-srh-tlv': {
            'Reserved_1': 'IANA Segment Routing Header TLVs: Reserved',
            'Reserved_2': 'IANA Segment Routing Header TLVs: Reserved',
            'Reserved_3': 'IANA Segment Routing Header TLVs: Reserved',
            'Reserved_6': 'IANA Segment Routing Header TLVs: Reserved',
            'Reserved_127': 'IANA Segment Routing Header TLVs: Reserved',
            'Reserved_255': 'IANA Segment Routing Header TLVs: Reserved',
        },
    }
    WONTFIX = {
        'ipv6-route-type': {
            'Nimrod': '#3043: no specification: the registry cites no document, and none gives a layout',
        },
    }
