# -*- coding: utf-8 -*-
"""The ICMP codes with no per-entry handler (#3008).

The families of :file:`examples/generators/option_families/icmp.py`. Each code
reaches the generic reader: ``_read_data_type_none`` of
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` or
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`, :meth:`ICMPv6._read_opt_none
<pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_none>`, or the ``_read_obj_none``,
``_read_mobility_none``, ``_read_card_none`` or ``_read_cxtp_none`` of
:class:`~pcapkit.protocols.internet.icmp.protocol.ICMP`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class ICMPCodesTests(_ledger.CodesLedger):
    """ICMPv4 and ICMPv6 types, Neighbor Discovery option types, and the codes of
    the extension objects and Experimental Mobility messages."""

    FAMILY_MODULE = 'icmp'

    UNDISSECTED = {
        'icmpv4-type': (),
        'icmpv6-type': (
            'Router_Renumbering',
            'ICMP_Node_Information_Query',
            'ICMP_Node_Information_Response',
            'Home_Agent_Address_Discovery_Request_Message',
            'Home_Agent_Address_Discovery_Reply_Message',
            'Mobile_Prefix_Solicitation',
            'Mobile_Prefix_Advertisement',
            'Certification_Path_Solicitation_Message',
            'Certification_Path_Advertisement_Message',
            'FMIPv6_Messages',
            'RPL_Control_Message',
            'Duplicate_Address_Request',
            'Duplicate_Address_Confirmation',
            'MPL_Control_Message',
        ),
        'icmpv6-nd-option': (
            'NBMA_Shortcut_Limit_Option',
            'CGA_option',
            'RSA_Signature_option',
            'Timestamp_option',
            'Trust_Anchor_option',
            'Certificate_option',
            'IP_Address_Prefix_Option',
            'New_Router_Prefix_Information_Option',
            'Link_layer_Address_Option',
            'Neighbor_Advertisement_Acknowledgment_Option',
            'PvD_ID_Router_Advertisement_Option',
            'MAP_Option',
            'Handover_Key_Request_Option',
            'Handover_Key_Reply_Option',
            'Handover_Assist_Information_Option',
            'Mobile_Node_Identifier_Option',
            'Proxy_Signature',
            'Address_Registration_Option',
            'NDOption_6LoWPAN_Context_Option',
            'Authoritative_Border_Router_Option',
            'NDOption_6LoWPAN_Capability_Indication_Option',
            'Crypto_ID_Parameters_Option',
            'NDP_Signature_Option',
            'Resource_Directory_Address_Option',
            'Consistent_Uptime_Option',
            'CARD_Request_option',
            'CARD_Reply_option',
            'Encrypted_DNS_Option',
        ),
        # Objects of ICMPv6 messages (RFC 8883 section 3.1, draft-ietf-6man-icmpv6-reflection-19
        # section 5).
        'icmp-extension-object': ('Extended_Information', 'Reflect_All'),
        # The Fast Handovers messages of RFC 4068 section 9 (#3768), and their IPv4 forms of
        # RFC 4988 section 8 (#3787).
        'icmp-mobility-subtype': ('RtSolPr', 'PrRtAdv', 'HI', 'HAck', 'RtSolPr_for_IPv4', 'PrRtAdv_for_IPv4',
                                  'HI_for_IPv4', 'HAck_for_IPv4'),
        'icmp-card-option': ('CARD_MN_AR_signature_option',),
        'icmp-cxtp-message': (),
    }
    FORMATLESS = {
        'icmpv4-type': {
            'Unassigned_1': 'IANA ICMP Type Numbers: Unassigned',
            'Unassigned_2': 'IANA ICMP Type Numbers: Unassigned',
            'Unassigned_7': 'IANA ICMP Type Numbers: Unassigned',
            'Reserved_19': 'IANA ICMP Type Numbers: Reserved (for Security)',
            'RFC3692_style_Experiment_1': 'RFC 4727 section 4: RFC3692-style Experiment 1',
            'RFC3692_style_Experiment_2': 'RFC 4727 section 4: RFC3692-style Experiment 2',
            'Reserved_255': 'IANA ICMP Type Numbers: Reserved',
        },
        'icmpv6-type': {
            'Reserved_0': 'IANA ICMPv6 Type Numbers: Reserved',
            'Private_experimentation_100': 'RFC 4443 section 2.1: Private experimentation',
            'Private_experimentation_101': 'RFC 4443 section 2.1: Private experimentation',
            'Reserved_for_expansion_of_ICMPv6_error_messages':
                'IANA ICMPv6 Type Numbers: Reserved for expansion of ICMPv6 error messages',
            'Private_experimentation_200': 'RFC 4443 section 2.1: Private experimentation',
            'Private_experimentation_201': 'RFC 4443 section 2.1: Private experimentation',
            'Reserved_for_expansion_of_ICMPv6_informational_messages':
                'IANA ICMPv6 Type Numbers: Reserved for expansion of ICMPv6 informational messages',
        },
        'icmpv6-nd-option': {
            'Unassigned_22': 'IANA IPv6 Neighbor Discovery Option Formats: Unassigned',
            'RFC3692_style_Experiment_1': 'RFC 4727 section 5.1.3: RFC3692-style Experiment 1',
            'RFC3692_style_Experiment_2': 'RFC 4727 section 5.1.3: RFC3692-style Experiment 2',
        },
    }
    WONTFIX = {
        'icmpv4-type': {
            'Alternate_Host_Address': '#3044',
            'Mobile_Host_Redirect': '#3044',
        },
    }

    def codes(self, label: 'str') -> 'dict[str, Any]':
        """CXTP message types as ICMP carries them: the CTAR and the CTAA (RFC 4067 section 3.2)."""
        if label != 'icmp-cxtp-message':
            return super().codes(label)
        from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType

        return {member.name: member for member in (CXTPMessageType.CTAR, CXTPMessageType.CTAA)}
