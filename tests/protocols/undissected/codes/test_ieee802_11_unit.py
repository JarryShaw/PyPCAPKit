# -*- coding: utf-8 -*-
"""The IEEE 802.11 Management frame subtypes and elements with no per-entry handler (#3008).

The ``ieee802_11-management``, ``ieee802_11-element`` and ``ieee802_11-extension``
families of :file:`examples/generators/option_families/ieee802_11.py`. A
proprietary Element ID has no published format, as a private-use one has none.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class IEEE802_11CodesTests(_ledger.CodesLedger):
    """IEEE 802.11 Management frame subtypes, Element IDs and Element ID Extensions."""

    FAMILY_MODULE = 'ieee802_11'

    UNDISSECTED = {
        'ieee802_11-management': (
            'Timing_Advertisement', 'Action', 'Action_No_Ack',
        ),
        'ieee802_11-element': (
            'CF_Parameter_Set', 'IBSS_Parameter_Set', 'Request', 'QBSS_Load', 'EDCA_Parameter_Set',
            'Traffic_Specification', 'Traffic_Classification', 'Schedule', 'Challenge_Text',
            'Power_Constraint', 'Power_Capability', 'TPC_Request', 'TPC_Report', 'Supported_Channels',
            'Channel_Switch_Announcement', 'Measurement_Request', 'Measurement_Report', 'Quiet', 'IBSS_DFS',
            'ERP', 'TS_Delay', 'TCLAS_Processing', 'QoS_Capabilities',
            'ElementID_802_15_Coexistence', 'AP_Channel_Report', 'Neighbor_Report', 'RCPI', 'Mobility_domain',
            'Fast_BSS_Transition_Information', 'Timeout_Interval', 'Resource_Information_Container',
            'DSE_registered_location', 'Supported_Regulatory_Classes', 'Extended_Channel_Switch_Announcement',
            'Secondary_Channel_Offset', 'BSS_Average_Access_Delay', 'Antenna_Information', 'RSNI',
            'Measurement_Pilot_Transmission_Information', 'BSS_Available_Admission_Capacity',
            'BSS_AC_Access_Delay', 'Time_Advertisement', 'RM_Enabled_Capabilities', 'Multiple_BSSID',
            'ElementID_20_40_BSS_Coexistence', 'ElementID_20_40_BSS_Intolerant_Channel',
            'Overlapping_BSS_Scan_Parameters', 'Resource_Information_Container_Descriptor',
            'Management_MIC_information_element', 'Event_Request', 'Event_Report', 'Diagnostic_Request',
            'Diagnostic_Report', 'Location_Parameters', 'Non_transmitted_BSSID_Capability', 'SSID_List',
            'Multiple_BSSID_Index', 'FMS_Descriptor', 'FMS_Request', 'FMS_Response', 'QoS_Traffic_Capability',
            'BSS_Max_Idle_Period', 'TFS_Request', 'TFS_Response', 'WNM_Sleep_Mode', 'TIM_Broadcast_Request',
            'TIM_Broadcast_Response', 'Collocated_Interference_Report', 'Channel_Usage', 'Time_Zone',
            'DMS_Request', 'DMS_Response', 'Link_Identifier', 'Wakeup_Schedule', 'Channel_Switch_Timing',
            'PTI_Control', 'PU_Buffer_Status', 'Interworking', 'Advertisement_Protocol',
            'Expedited_bandwidth_request', 'QoS_Map_Set', 'Roaming_Consortium', 'Emergency_Alert',
            'Mesh_Configuration', 'Mesh_ID', 'Mesh_Link_Metric_Report', 'Congestion_Notification',
            'Mesh_Peering_Management', 'Mesh_Channel_Switch_Parameters', 'Mesh_Awake_Window', 'Beacon_Timing',
            'MCCAOP_Setup_Request', 'MCCAOP_Setup_Reply', 'MCCAOP_Advertisement', 'MCCAOP_Teardown',
            'Gate_Announcement', 'Root_Announcement', 'Extended_Capability', 'Path_Request', 'Path_Reply',
            'Path_Error', 'Proxy_Update', 'Proxy_Update_Confirmation', 'Authenticated_Mesh_Peering_Exchange',
            'MIC', 'Destination_URI', 'U_APSD_Coexistence', 'DMG_Wakeup_Schedule', 'Extended_Schedule',
            'STA_Availability', 'DMG_TSPEC', 'Next_DMG_AT', 'DMG_Capabilities', 'DMG_Operation',
            'DMG_BSS_Parameter_Change', 'DMG_Beam_refinement', 'Channel_measurement_feedback', 'Awake_Window',
            'Multi_band', 'ADDBA_extension', 'NextPCP_List', 'PCP_Handover', 'DMG_Link_Margin',
            'Switching_Stream', 'Session_Transition', 'Dynamic_Tone_Pairing_Report', 'Cluster_report',
            'Relay_capabilities', 'Relay_transfer_parameter_set', 'BeamLink_Maintenance',
            'Multiple_MAC_Sublayers', 'U_PID', 'DMG_Link_Adaptation_Acknowledgement',
            'MCCAOP_Advertisement_Overview', 'Quiet_Period_Request', 'Quiet_Period_Response', 'QMF_Policy',
            'ECPAC_Policy', 'Cluster_Time_Offset', 'Intra_Access_Category_Priority', 'SCS_Descriptor',
            'QLoad_Report', 'HCCA_TXOP_Update_Count', 'Higher_Layer_Stream_ID', 'GCR_Group_Address',
            'Antenna_Sector_ID_Pattern', 'Extended_BSS_Load', 'Wide_Bandwidth_Channel_Switch',
            'Transmit_Power_Envelope', 'Channel_Switch_Wrapper', 'AID', 'Quiet_Channel',
            'Operating_Mode_Notification', 'UPSIM', 'ReducedNeighborReport', 'TVHTOperation',
            'Device_Location_Information', 'White_Space_Map', 'Fine_Timing_Measurement_Parameters',
            'S1G_Open_Loop_Link_Margin_Index', 'RPS', 'Page_Slice', 'AID_Request', 'AID_Response',
            'S1G_Sector_Operation', 'S1G_Beacon_Compatibility', 'Short_Beacon_Interval', 'Change_Sequence',
            'TWT', 'S1G_Capabilities', 'Subchannel_Selective_Transmission', 'Authentication_Control',
            'TSF_Timer_Accuracy', 'Relay', 'Reachable_Address', 'Relay_Discovery', 'Extended_Length',
            'AID_Announcement', 'Short_Probe_Response_Option', 'Activity_Specification',
            'Sectorized_Group_ID_List', 'S1G_Operation', 'Header_Compression', 'SST_Operation', 'MAD',
            'Relay_Activation', 'CAG_Number', 'FILS_Public_Key', 'AP_CSN', 'FILS_Indication',
            'Differentiated_Initial_Link_Setup', 'Fragment', 'RSN_Extension',
        ),
        'ieee802_11-extension': (
            'Association_Delay_Info', 'FILS_Request_Parameters', 'FILS_Key_Confirmation', 'FILS_Session',
            'FILS_HLP_Container', 'FILS_IP_Address_Assignment', 'Key_Delivery', 'FILS_Wrapped_Data',
            'FTM_Synchronization_Info', 'Extended_Request', 'Estimated_Service_Parameters', 'FILS_Public_Key',
            'Nonce', 'Future_Channel_Guidance', 'Service_Hint', 'Service_Hash', 'CDMG_Capabilities',
            'Dynamic_Bandwidth_Control', 'CDMG_Extended_Schedule', 'SSW_Report', 'Cluster_Probe',
            'Extended_Cluster_Report', 'Cluster_Switch_Announcement', 'Enhanced_Beam_Tracking', 'SPSH_Report',
            'Clustering_Interference_Assessment', 'ElementIDExtension_45MG_Capabilities',
            'ElementIDExtension_45MG_Operation', 'Operating_Mode_Notification',
            'ElementIDExtension_45MG_Link_Margin', 'ElementIDExtension_45MG_Link_Adaptation_Acknowledgment',
            'Diffie_Hellman_Parameter', 'Password_identifier', 'GLK_GCR_Parameter_Set', 'UORA_Parameter_Set',
            'MU_EDCA_Parameter_Set', 'Spatial_Reuse_Parameter_Set', 'GAS_Extensions',
            'NDP_Feedback_Report_Parameter_Set', 'BSS_Color_Change_Announcement', 'Quiet_Time_Period_Setup',
            'Vendor_Specific_Request', 'ESS_Report', 'OPS', 'HE_BSS_Load', 'WUR_Capabilities',
            'WUR_Operation', 'WUR_Mode', 'WUR_Discovery', 'Max_Channel_Switch_Time',
            'Estimated_Service_Parameters_Outbound', 'Operating_Channel_Information', 'Multiple_BSSID_Configuration',
            'Non_Inheritance', 'Known_BSSID', 'Short_SSID_List', 'HE_6_GHz_Band_Capabilities',
            'UL_MU_Power_Capabilities', 'EDMG_Capabilities', 'EDMG_Operation', 'EDMG_Extended_Schedule',
            'EDMG_Channel_Measurement_Feedback', 'EDMG_Group_ID_Set', 'EDMG_BRP_Request',
            'EDMG_Training_Field_Schedule', 'EDMG_Partial_Sector_Level_Sweep', 'MIMO_Setup_Control',
            'MIMO_Poll_Control', 'MIMO_Feedback_Control', 'MIMO_Selection_Control',
            'EDMG_Flow_Control_Extension_Configuration', 'QoS_Triggered_Unscheduled',
            'Unsolicited_Block_Ack_Extension', 'SAR_Configuration', 'TDD_Slot_Structure', 'TDD_Slot_Schedule',
            'TDD_Route', 'Digital_BF_Feedback', 'TDD_Bandwidth_Request', 'TDD_Synchronization',
            'EDMG_Wide_Bandwidth_Channel_Switch', 'DMG_Discovery_Assistance', 'Extended_Link_Measurement',
            'DMG_STA_Transceiver_Parameters', 'WUR_Protection', 'Mirrored_SCS', 'TCLAS_Mask_element',
            'Supplemental_Class_2_Capabilities', 'OCT_Source', 'Rejected_Groups',
            'Anti_Clogging_Token_Container', 'Secure_LTF_Parameters',
            'ISTA_Passive_TB_Ranging_Measurement_Report', 'RSTA_Passive_TB_Ranging_Measurement_Report',
            'Passive_TB_Ranging_LCI_Table_element', 'ISTA_Availability_Window', 'RSTA_Availability_Window',
            'PASN_Parameters', 'Ranging_Parameters', 'Direction_Measurement_Results', 'Multiple_AOD_Feedback',
            'Multiple_Best_AWV_ID', 'LOS_Likelihood', 'EHT_Operation', 'Multi_Link', 'EHT_Capabilities',
            'TID_To_Link_Mapping', 'Multi_Link_Traffic', 'EBCS_Parameters', 'EBCS_TIM', 'QoS_Characteristics',
            'AKM_Suite_Selector_element', 'DMG_OCB', 'Originator_Preferred_MCS',
            'Sensing_Measurement_Parameters', 'Sensing', 'SBP_Parameters', 'DMG_Sensing_Capabilities',
            'DMG_Sensing_Beam_Descriptor', 'DMG_Sensing_Short_Capabilities', 'DMG_Sensing_Measurement_Setup',
            'DMG_Sensing_Image_Range_Axis_LUT', 'DMG_Sensing_Image_Doppler_Axis_LUT',
            'DMG_Sensing_Report_Control', 'DMG_Sensing_Report', 'BRP_Sensing', 'DMG_Passive_Sensing_Beacon',
            'DMG_Beacon_Sector_Descriptor', 'DMG_Sensing_Measurement_Exchange_Duration', 'DMG_SBP_Parameters',
            'MLO_Link_Information', 'AID_Bitmap', 'Bandwidth_Indication', 'Known_STA_Identification',
            'Non_AP_STA_Regulatory_Connectivity', 'Device_ID', 'IRM', 'PASN_Encrypted_Data',
            'TWT_Information_Extension', 'TWT_Constraint_Parameters', 'Tunneled_PASN', 'PASN_ID',
            'Measurement_ID', 'DS_MAC_Address', 'EPP', 'OTA_MAC_Collision_Warning', 'AID_List',
            'CIP_Capabilities', 'UHR_Operation', 'UHR_Capabilities', 'MAPC', 'SMD_Information',
            'SMD_BSS_Transition_Parameters', 'Extended_Channel_Usage', 'UHR_Mode_Change', 'UHR_Parameters',
            'Tx_Power_Indication', 'NAI_Realms_Hint', 'Supported_Groups', 'Security_Profile',
            'EPP_Group_Parameters_Update', 'PoW_element', 'ElementIDExtension_6_GHz_Extended_Regulatory_Info',
            'Authorization_ID_Anonce', 'Authorization_ID_Proof', 'AMP_Capabilities',
        ),
    }

    FORMATLESS = {
        'ieee802_11-management': {
            'Reserved_7': 'IEEE 802.11-2020 Table 9-1: Reserved',
            'Reserved_15': 'IEEE 802.11-2020 Table 9-1: Reserved',
        },
        'ieee802_11-element': {
            'Reserved_2': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Reserved_8': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Reserved_9': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Broadcom_Proprietary': 'IEEE 802.11 ANA, ElementIDs sheet: Broadcom Proprietary',
            'Reserved_77': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Reserved_103': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Agere_proprietary_128': 'IEEE 802.11 ANA, ElementIDs sheet: Agere proprietary',
            'Agere_proprietary_129': 'IEEE 802.11 ANA, ElementIDs sheet: Agere proprietary',
            'Cisco_proprietary_133': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_134': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_135': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_136': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_149': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_150': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_155': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Cisco_proprietary_156': 'IEEE 802.11 ANA, ElementIDs sheet: Cisco proprietary',
            'Symbol_proprietary_173': 'IEEE 802.11 ANA, ElementIDs sheet: Symbol proprietary',
            'Symbol_proprietary_176': 'IEEE 802.11 ANA, ElementIDs sheet: Symbol proprietary',
            'Symbol_proprietary_178': 'IEEE 802.11 ANA, ElementIDs sheet: Symbol proprietary',
            'Symbol_proprietary_179': 'IEEE 802.11 ANA, ElementIDs sheet: Symbol proprietary',
            'Reserved_180': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved (for use in ISO/IEC 20011)',
            'Reserved_203': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Philips_proprietary': 'IEEE 802.11 ANA, ElementIDs sheet: Philips proprietary',
            'Reserved_243': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Reserved_253': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
            'Reserved_254': 'IEEE 802.11 ANA, ElementIDs sheet: Reserved',
        },
        'ieee802_11-extension': {
            'Reserved_165': 'IEEE 802.11 ANA, Element ID Extension 1 sheet: Reserved',
            'Reserved_255': 'IEEE 802.11 ANA, Element ID Extension 1 sheet: Reserved',
        },
    }

    def handled(self, label: 'str') -> 'set[Any]':
        """Element ID 255 as well, which announces the Element ID Extension the extension family reads."""
        from pcapkit.const.ieee802_11.element_id import ElementID

        if label == 'ieee802_11-element':
            return super().handled(label) | {ElementID.Element_ID_Extension_1}
        return super().handled(label)
