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
            'Van_Jacobson_Compressed_TCP_IP',
            'Van_Jacobson_Uncompressed_TCP_IP',
            'Bridging_PDU',
            'Stream_Protocol',
            'Banyan_Vines',
            'NETBIOS_Framing',
            'Serial_Data_Transport_Protocol',
            'SNA_over_802_2',
            'SNA',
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
            'Single_link_compression_in_multilink',
            'Compressed_datagram',
            'Protocol_802_1d_Hello_Packets',
            'IBM_Source_Routing_BPDU',
            'DEC_LANBridge100_Spanning_Tree',
            'Cisco_Discovery_Protocol',
            'RTP_IPHC_Compressed_TCP_No_Delta',
            'RTP_IPHC_Context_State',
            'RTP_IPHC_Compressed_UDP_16',
            'RTP_IPHC_Compressed_RTP_16',
            'Stacker_LZS',
            'OpenDOF',
            'Vendor_Specific_Protocol',
            'TRILL_Link_State_Protocol',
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
            'ETSI_TETRA_Network_Protocol_Type_1': ('ETSI EN 300 392-5 clause 4.10.1: TNP1 rides '
                                                   'UDP port 4024 and defines no PPP packet'),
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
            'NTCITS_IPI_Control_Protocol': ('NTCIP 2103 section 2.2.1.1: T2 Control Protocol, '
                                            'a null protocol'),
            'Not_Used_reserved_0x80CF': 'IANA PPP DLL Protocol Numbers: Not Used - reserved',
            'Not_Used_reserved_0x80FF': 'IANA PPP DLL Protocol Numbers: Not Used - reserved',
            'ETSI_TETRA_TNP1_Control_Protocol': ('ETSI EN 300 392-5 clause 4.10.1: TNP1 rides '
                                                 'UDP port 4024 and defines no PPP control '
                                                 'protocol'),
        },
    }

    WONTFIX = {
        'ppp-control': {
            'AppleTalk_EDDP': '#3543: no published format',
            'AppleTalk_SmartBuffered': '#3543: no published format',
            'Cisco_Systems': '#3543: no published format',
            'Ascom_Timeplex_0x0043': '#3543: no published format',
            'Fujitsu_Link_Backup_and_Load_Balancing': '#3543: no published format',
            'DCA_Remote_Lan': '#3543: no published format',
            'IPv6_Header_Compression': '#3543: no published format',
            'KNX_Bridging_Data': '#3543: no published format',
            'Stampede_Bridging': '#3543: no published format',
            'Netcs_Twin_Routing_0x0209': '#3543: no published format',
            'STP_Scheduled_Transfer_Protocol': '#3543: no published format',
            'EDP_Extreme_Discovery_Protocol': '#3543: no published format',
            'Optical_Supervisory_Channel_Protocol_0x0211': '#3543: no published format',
            'Optical_Supervisory_Channel_Protocol_0x0213': '#3543: no published format',
            'Luxcom': '#3543: no published format',
            'Sigma_Network_Systems': '#3543: no published format',
            'Apple_Client_Server_Protocol': '#3543: no published format',
            'IEEE_p1284_4_standard_data_packets': ('#3546: IEEE 1284.4 is paywalled, '
                                                   'and no public text puts it on PPP'),
            'Multichannel_Flow_Treatment_Protocol_0x0289': '#3543: no published format',
            'Cray_Communications_Control_Protocol': '#3543: no published format',
            'CDPD_Mobile_Network_Registration_Protocol': '#3543: no published format',
            'Expand_accelerator_protocol': '#3543: no published format',
            'ODSICP_NCP': '#3543: no published format',
            'DOCSIS_DLL': '#3543: no published format',
            'Cetacean_Network_Detection_Protocol': '#3543: no published format',
            'RefTek_Protocol': '#3543: no published format',
            'Fibre_Channel': '#3543: no published format',
            'Stream_Protocol_Control_Protocol': '#3543: no published format',
            'Cisco_Systems_Control_Protocol': '#3543: no published format',
            'Ascom_Timeplex_0x8043': '#3543: no published format',
            'Fujitsu_LBLB_Control_Protocol': '#3543: no published format',
            'DCA_Remote_Lan_Network_Control_Protocol': '#3543: no published format',
            'IP6_Header_Compression_Control_Protocol': '#3543: no published format',
            'KNX_Bridging_Control_Protocol': '#3543: no published format',
            'Stampede_Bridging_Control_Protocol': '#3543: no published format',
            'MP_Control_Protocol': '#3543: no published format',
            'Cisco_Discovery_Protocol_Control': '#3546: no published document',
            'Netcs_Twin_Routing_0x8209': '#3543: no published format',
            'STP_Control_Protocol': '#3543: no published format',
            'EDPCP_Extreme_Discovery_Protocol_Ctrl_Prtcl': '#3543: no published format',
            'Apple_Client_Server_Protocol_Control': '#3543: no published format',
            'IEEE_p1284_4_standard_Protocol_Control': ('#3546: IEEE 1284.4 is paywalled, '
                                                       'and no public text puts it on PPP'),
            'Multichannel_Flow_Treatment_Protocol_0x8289': '#3543: no published format',
            'Shiva_Password_Authentication_Protocol': '#3543: no published format',
            'Container_Control_Protocol': '#3543: no published format',
            'RSA_Authentication_Protocol': '#3543: no published format',
            'Mitsubishi_Security_Info_Exch_Ptcl': '#3543: no published format',
            'Stampede_Bridging_Authorization_Protocol': '#3543: no published format',
            'Proprietary_Authentication_Protocol_0xC281': '#3543: no published format',
            'Proprietary_Authentication_Protocol_0xC283': '#3543: no published format',
            'Proprietary_Node_ID_Authentication_Protocol': '#3543: no published format',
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
