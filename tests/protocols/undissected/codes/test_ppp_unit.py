# -*- coding: utf-8 -*-
"""The PPP protocol numbers with no per-entry handler (#3008).

The ``ppp-control`` family of :file:`examples/generators/option_families/ppp.py`. A
protocol number with neither a control packet layout nor a ``PPP.__proto__`` entry is
carried as the payload, which reaches :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

"""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class PPPCodesTests(_ledger.CodesLedger):
    """PPP protocol numbers."""

    FAMILY_MODULE = 'ppp'

    UNDISSECTED = {
        'ppp-control': (
            'Padding_Protocol',
            'ROHC_small_CID',
            'ROHC_large_CID',
            'OSI_Network_Layer',
            'Xerox_NS_IDP',
            'DECnet_Phase_IV',
            'Appletalk',
            'Novell_IPX',
            'Van_Jacobson_Compressed_TCP_IP',
            'Van_Jacobson_Uncompressed_TCP_IP',
            'Bridging_PDU',
            'Stream_Protocol',
            'Banyan_Vines',
            'Multi_Link',
            'NETBIOS_Framing',
            'Serial_Data_Transport_Protocol',
            'SNA_over_802_2',
            'SNA',
            'IPv6_Header_Compression',
            'KNX_Bridging_Data',
            'Encryption',
            'Individual_Link_Encryption',
            'PPP_Muxing',
            'Vendor_Specific_Network_Protocol',
            'TRILL_Network_Protocol',
            'RTP_IPHC_Full_Header',
            'RTP_IPHC_Compressed_TCP',
            'RTP_IPHC_Compressed_Non_TCP',
            'RTP_IPHC_Compressed_UDP_8',
            'RTP_IPHC_Compressed_RTP_8',
            'MP_Protocol',
            'NTCITS_IPI',
            'Single_link_compression_in_multilink',
            'Compressed_datagram',
            'Protocol_802_1d_Hello_Packets',
            'IBM_Source_Routing_BPDU',
            'DEC_LANBridge100_Spanning_Tree',
            'Cisco_Discovery_Protocol',
            'STP_Scheduled_Transfer_Protocol',
            'MPLS_Unicast',
            'MPLS_Multicast',
            'IEEE_p1284_4_standard_data_packets',
            'ETSI_TETRA_Network_Protocol_Type_1',
            'Multichannel_Flow_Treatment_Protocol_0x0289',
            'RTP_IPHC_Compressed_TCP_No_Delta',
            'RTP_IPHC_Context_State',
            'RTP_IPHC_Compressed_UDP_16',
            'RTP_IPHC_Compressed_RTP_16',
            'CDPD_Mobile_Network_Registration_Protocol',
            'ODSICP_NCP',
            'DOCSIS_DLL',
            'Stacker_LZS',
            'Fibre_Channel',
            'OpenDOF',
            'Vendor_Specific_Protocol',
            'TRILL_Link_State_Protocol',
            'OSI_Network_Layer_Control_Protocol',
            'Xerox_NS_IDP_Control_Protocol',
            'DECnet_Phase_IV_Control_Protocol',
            'Appletalk_Control_Protocol',
            'Novell_IPX_Control_Protocol',
            'Bridging_NCP',
            'Stream_Protocol_Control_Protocol',
            'Banyan_Vines_Control_Protocol',
            'NETBIOS_Framing_Control_Protocol',
            'Serial_Data_Control_Protocol',
            'SNA_over_802_2_Control_Protocol',
            'SNA_Control_Protocol',
            'IP6_Header_Compression_Control_Protocol',
            'KNX_Bridging_Control_Protocol',
            'Encryption_Control_Protocol',
            'Individual_Link_Encryption_Control_Protocol',
            'PPP_Muxing_Control_Protocol',
            'Vendor_Specific_Network_Control_Protocol',
            'TRILL_Network_Control_Protocol',
            'MP_Control_Protocol',
            'NTCITS_IPI_Control_Protocol',
            'single_link_compression_in_multilink_control',
            'Compression_Control_Protocol',
            'Cisco_Discovery_Protocol_Control',
            'STP_Control_Protocol',
            'MPLSCP',
            'IEEE_p1284_4_standard_Protocol_Control',
            'ETSI_TETRA_TNP1_Control_Protocol',
            'Multichannel_Flow_Treatment_Protocol_0x8289',
            'Link_Quality_Report',
            'CallBack_Control_Protocol',
            'BACP_Bandwidth_Allocation_Control_Protocol',
            'BAP',
            'Vendor_Specific_Authentication_Protocol',
            'Extensible_Authentication_Protocol',
        ),
    }
    FORMATLESS = {
        'ppp-control': {
            'Unassigned_0x0037': 'IANA PPP DLL Protocol Numbers: Unassigned',
            'Reserved_0x0071': 'IANA PPP DLL Protocol Numbers: Reserved',
            'Reserved_0x007D': 'IANA PPP DLL Protocol Numbers: Reserved (Control Escape)',
            'Reserved_0x007F': 'IANA PPP DLL Protocol Numbers: Reserved (compression inefficient)',
            'Unassigned_0x0081': 'IANA PPP DLL Protocol Numbers: Unassigned',
            'Unassigned_0x0083': 'IANA PPP DLL Protocol Numbers: Unassigned',
            'Reserved_0x00CF': 'IANA PPP DLL Protocol Numbers: Reserved (PPP NLPID)',
            'Reserved_0x00FF': 'IANA PPP DLL Protocol Numbers: Reserved (compression inefficient)',
            'Reserved_0x802D': 'IANA PPP DLL Protocol Numbers: Reserved',
            'Reserved_0x802F': 'IANA PPP DLL Protocol Numbers: Reserved',
            'Unassigned_0x8037': 'IANA PPP DLL Protocol Numbers: Unassigned',
            'Reserved_0x8039': 'IANA PPP DLL Protocol Numbers: Reserved',
            'Reserved_0x803B': 'IANA PPP DLL Protocol Numbers: Reserved',
            'Multi_Link_Control_Protocol': 'RFC 1990 section 5: Multi-Link Control Protocol',
            'Reserved_0x8071': 'IANA PPP DLL Protocol Numbers: Reserved',
            'Not_Used_reserved_0x807D': 'IANA PPP DLL Protocol Numbers: Not Used - reserved',
            'Unassigned_0x8081': 'IANA PPP DLL Protocol Numbers: Unassigned',
            'Unassigned_0x8083': 'IANA PPP DLL Protocol Numbers: Unassigned',
            'Not_Used_reserved_0x80CF': 'IANA PPP DLL Protocol Numbers: Not Used - reserved',
            'Not_Used_reserved_0x80FF': 'IANA PPP DLL Protocol Numbers: Not Used - reserved',
        },
    }

    WONTFIX = {
        'ppp-control': {
            'AppleTalk_EDDP': '#3543',
            'AppleTalk_SmartBuffered': '#3543',
            'Cisco_Systems': '#3543',
            'Ascom_Timeplex_0x0043': '#3543',
            'Fujitsu_Link_Backup_and_Load_Balancing': '#3543',
            'DCA_Remote_Lan': '#3543',
            'Stampede_Bridging': '#3543',
            'Netcs_Twin_Routing_0x0209': '#3543',
            'EDP_Extreme_Discovery_Protocol': '#3543',
            'Optical_Supervisory_Channel_Protocol_0x0211': '#3543',
            'Optical_Supervisory_Channel_Protocol_0x0213': '#3543',
            'Luxcom': '#3543',
            'Sigma_Network_Systems': '#3543',
            'Apple_Client_Server_Protocol': '#3543',
            'Cray_Communications_Control_Protocol': '#3543',
            'Expand_accelerator_protocol': '#3543',
            'Cetacean_Network_Detection_Protocol': '#3543',
            'RefTek_Protocol': '#3543',
            'Cisco_Systems_Control_Protocol': '#3543',
            'Ascom_Timeplex_0x8043': '#3543',
            'Fujitsu_LBLB_Control_Protocol': '#3543',
            'DCA_Remote_Lan_Network_Control_Protocol': '#3543',
            'Stampede_Bridging_Control_Protocol': '#3543',
            'Netcs_Twin_Routing_0x8209': '#3543',
            'EDPCP_Extreme_Discovery_Protocol_Ctrl_Prtcl': '#3543',
            'Apple_Client_Server_Protocol_Control': '#3543',
            'Shiva_Password_Authentication_Protocol': '#3543',
            'Container_Control_Protocol': '#3543',
            'RSA_Authentication_Protocol': '#3543',
            'Mitsubishi_Security_Info_Exch_Ptcl': '#3543',
            'Stampede_Bridging_Authorization_Protocol': '#3543',
            'Proprietary_Authentication_Protocol_0xC281': '#3543',
            'Proprietary_Authentication_Protocol_0xC283': '#3543',
            'Proprietary_Node_ID_Authentication_Protocol': '#3543',
        },
    }

    def handled(self, label: 'str') -> 'set[Any]':
        """The protocol numbers ``PPP.__proto__`` hands on as well."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        return super().handled(label) | set(PPP.__proto__)

    def round_trip(self, label: 'str', name: 'str', code: 'Any') -> 'str':
        """A frame of ``code`` carries its payload as Raw, and rebuilds byte for byte."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        payload = struct.pack('!I', int(code))
        octets = PPP.from_fields(protocol=code, payload=payload).data
        frame = PPP(octets, len(octets))
        if _ledger.class_path(frame.payload) != _ledger.RAW or frame.payload.data != payload:
            return f'the payload reaches {_ledger.class_path(frame.payload)}'
        again = PPP.from_data(frame.info).data
        return '' if again == octets else f'{octets.hex()} != {again.hex()}'
