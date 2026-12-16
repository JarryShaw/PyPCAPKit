# -*- coding: utf-8 -*-
"""The BGP message types, capabilities and path attributes with no per-entry handler (#2981).

The ``bgp-message``, ``bgp-capability`` and ``bgp-attribute`` families of
:file:`examples/generators/option_families/bgp.py`. Each code reaches the generic
reader: :meth:`BGPv4._read_msg_unknown
<pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_msg_unknown>`,
:meth:`BGPv4._read_cap_unknown
<pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_cap_unknown>` or
:meth:`BGPv4._read_attr_unknown
<pcapkit.protocols.application.bgpv4.protocol.BGPv4._read_attr_unknown>`.

"""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class BGPCodesTests(_ledger.CodesLedger):
    """BGP message types, capability codes and path attribute type codes."""

    FAMILY_MODULE = 'bgp'

    UNDISSECTED = {
        'bgp-message': (),
        'bgp-capability': (
            'Outbound_Route_Filtering_Capability',
            'Multiple_routes_to_a_destination_capability',
            'Extended_Next_Hop_Encoding',
            'BGPsec_Capability',
            'Multiple_Labels_Capability',
            'BGP_Role',
            'Deprecated',
            'Support_for_Dynamic_Capability',
            'Multisession_BGP_Capability',
            'Long_Lived_Graceful_Restart_Capability',
            'Routing_Policy_Distribution',
            'FQDN_Capability',
            'BFD_Strict_Mode_Capability',
            'Software_Version_Capability',
            'PATHS_LIMIT_Capability',
            'Link_Local_Next_Hop_Capability',
            'Edge_Metadata_Capability',
            'Prestandard_Route_Refresh',
            'Prestandard_Outbound_Route_Filtering_129',
            'Prestandard_Outbound_Route_Filtering_130',
            'Prestandard_Multisession',
            'Prestandard_FQDN',
            'Prestandard_OPERATIONAL_message',
        ),
        'bgp-attribute': (
            'DPA',
            'ADVERTISER',
            'RCID_PATH_CLUSTER_ID',
            'SAFI_Specific_Attribute',
            'Connector_Attribute',
            'AS_PATHLIMIT',
            'PMSI_TUNNEL',
            'Tunnel_Encapsulation',
            'Traffic_Engineering',
            'IPv6_Address_Specific_Extended_Community',
            'AIGP',
            'PE_Distinguisher_Labels',
            'BGP_Entropy_Label_Capability_Attribute',
            'BGP_LS_Attribute',
            'Deprecated_30',
            'Deprecated_31',
            'BGPsec_Path',
            'BGP_Community_Container_Attribute',
            'BGP_Domain_Path',
            'SFP_attribute',
            'BFD_Discriminator',
            'Next_Hop_Dependent_Characteristic',
            'BGP_Prefix_SID',
            'BIER',
            'Edge_Metadata_Path_Attribute',
            'ATTR_SET',
            'Deprecated_129',
            'Deprecated_241',
            'Deprecated_242',
            'Deprecated_243',
        ),
    }
    FORMATLESS = {
        'bgp-message': {
            'Reserved_0': 'IANA BGP Message Types: Reserved',
        },
        'bgp-capability': {
            'Reserved_0': 'IANA Capability Codes: Reserved',
            'Reserved_255': 'IANA Capability Codes: Reserved',
        },
        'bgp-attribute': {
            'Reserved_0': 'IANA BGP Path Attributes: Reserved',
            'Reserved_for_development': 'IANA BGP Path Attributes: Reserved for development',
        },
    }

    def round_trip(self, label: 'str', name: 'str', code: 'Any') -> 'str':
        """A message of a reserved Type parses as its octets, and rebuilds byte for byte.

        A construction refuses a reserved Type, so the message is built by hand,
        and rebuilt from its parsed data, which reports it rather than refusing it.

        """
        if label != 'bgp-message':
            return super().round_trip(label, name, code)
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        octets = b'\xff' * 16 + struct.pack('!HB', 19, int(code))
        message = BGPv4(octets, len(octets))
        if message.info.message != b'':
            return f'the message reads as {message.info.message!r}'
        again = BGPv4.from_data(message.info).data
        return '' if again == octets else f'{octets.hex()} != {again.hex()}'
