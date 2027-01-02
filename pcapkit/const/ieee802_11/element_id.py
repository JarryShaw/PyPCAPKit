# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""IEEE 802.11 Element IDs
=============================

.. module:: pcapkit.const.ieee802_11.element_id

This module contains the constant enumeration for **IEEE 802.11 Element IDs**,
which is automatically generated from :class:`pcapkit.vendor.ieee802_11.element_id.ElementID`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ElementID']


class ElementID(EnumRegistry, IntEnum):
    """[ElementID] IEEE 802.11 Element IDs [:ieee:`802.11-2020`, Table 9-92]"""

    #: SSID
    SSID = 0

    #: Supported Rates
    Supported_Rates = 1

    #: Reserved
    Reserved_2 = 2

    #: DS Parameter Set
    DS_Parameter_Set = 3

    #: CF Parameter Set
    CF_Parameter_Set = 4

    #: TIM
    TIM = 5

    #: IBSS Parameter Set
    IBSS_Parameter_Set = 6

    #: Country
    Country = 7

    #: Reserved
    Reserved_8 = 8

    #: Reserved
    Reserved_9 = 9

    #: Request
    Request = 10

    #: QBSS Load
    QBSS_Load = 11

    #: EDCA Parameter Set
    EDCA_Parameter_Set = 12

    #: Traffic Specification
    Traffic_Specification = 13

    #: Traffic Classification
    Traffic_Classification = 14

    #: Schedule
    Schedule = 15

    #: Challenge Text
    Challenge_Text = 16

    #: Power Constraint
    Power_Constraint = 32

    #: Power Capability
    Power_Capability = 33

    #: TPC Request
    TPC_Request = 34

    #: TPC Report
    TPC_Report = 35

    #: Supported Channels
    Supported_Channels = 36

    #: Channel Switch Announcement
    Channel_Switch_Announcement = 37

    #: Measurement Request
    Measurement_Request = 38

    #: Measurement Report
    Measurement_Report = 39

    #: Quiet
    Quiet = 40

    #: IBSS DFS
    IBSS_DFS = 41

    #: ERP
    ERP = 42

    #: TS Delay
    TS_Delay = 43

    #: TCLAS Processing
    TCLAS_Processing = 44

    #: HT Capabilities
    HT_Capabilities = 45

    #: QoS Capabilities
    QoS_Capabilities = 46

    #: Broadcom Proprietary
    Broadcom_Proprietary = 47

    #: Robust Security Network
    Robust_Security_Network = 48

    #: 802.15 Coexistence
    ElementID_802_15_Coexistence = 49

    #: Extended supported rates
    Extended_supported_rates = 50

    #: AP Channel Report
    AP_Channel_Report = 51

    #: Neighbor Report
    Neighbor_Report = 52

    #: RCPI
    RCPI = 53

    #: Mobility domain
    Mobility_domain = 54

    #: Fast BSS Transition Information
    Fast_BSS_Transition_Information = 55

    #: Timeout Interval
    Timeout_Interval = 56

    #: Resource Information Container
    Resource_Information_Container = 57

    #: DSE registered location
    DSE_registered_location = 58

    #: Supported Regulatory Classes
    Supported_Regulatory_Classes = 59

    #: Extended Channel Switch Announcement
    Extended_Channel_Switch_Announcement = 60

    #: HT Operation
    HT_Operation = 61

    #: Secondary Channel Offset
    Secondary_Channel_Offset = 62

    #: BSS Average Access Delay
    BSS_Average_Access_Delay = 63

    #: Antenna Information
    Antenna_Information = 64

    #: RSNI
    RSNI = 65

    #: Measurement Pilot Transmission Information
    Measurement_Pilot_Transmission_Information = 66

    #: BSS Available Admission Capacity
    BSS_Available_Admission_Capacity = 67

    #: BSS AC Access Delay
    BSS_AC_Access_Delay = 68

    #: Time Advertisement
    Time_Advertisement = 69

    #: RM Enabled Capabilities
    RM_Enabled_Capabilities = 70

    #: Multiple BSSID
    Multiple_BSSID = 71

    #: 20/40 BSS Coexistence
    ElementID_20_40_BSS_Coexistence = 72

    #: 20/40 BSS Intolerant Channel
    ElementID_20_40_BSS_Intolerant_Channel = 73

    #: Overlapping BSS Scan Parameters
    Overlapping_BSS_Scan_Parameters = 74

    #: Resource Information Container Descriptor
    Resource_Information_Container_Descriptor = 75

    #: Management MIC information element
    Management_MIC_information_element = 76

    #: Reserved
    Reserved_77 = 77

    #: Event Request
    Event_Request = 78

    #: Event Report
    Event_Report = 79

    #: Diagnostic Request
    Diagnostic_Request = 80

    #: Diagnostic Report
    Diagnostic_Report = 81

    #: Location Parameters
    Location_Parameters = 82

    #: Non-transmitted BSSID Capability
    Non_transmitted_BSSID_Capability = 83

    #: SSID List
    SSID_List = 84

    #: Multiple BSSID-Index
    Multiple_BSSID_Index = 85

    #: FMS Descriptor
    FMS_Descriptor = 86

    #: FMS Request
    FMS_Request = 87

    #: FMS Response
    FMS_Response = 88

    #: QoS Traffic Capability
    QoS_Traffic_Capability = 89

    #: BSS Max Idle Period
    BSS_Max_Idle_Period = 90

    #: TFS Request
    TFS_Request = 91

    #: TFS Response
    TFS_Response = 92

    #: WNM-Sleep Mode
    WNM_Sleep_Mode = 93

    #: TIM Broadcast Request
    TIM_Broadcast_Request = 94

    #: TIM Broadcast Response
    TIM_Broadcast_Response = 95

    #: Collocated Interference Report
    Collocated_Interference_Report = 96

    #: Channel Usage
    Channel_Usage = 97

    #: Time Zone
    Time_Zone = 98

    #: DMS Request
    DMS_Request = 99

    #: DMS Response
    DMS_Response = 100

    #: Link Identifier
    Link_Identifier = 101

    #: Wakeup Schedule
    Wakeup_Schedule = 102

    #: Reserved
    Reserved_103 = 103

    #: Channel Switch Timing
    Channel_Switch_Timing = 104

    #: PTI Control
    PTI_Control = 105

    #: PU Buffer Status
    PU_Buffer_Status = 106

    #: Interworking
    Interworking = 107

    #: Advertisement Protocol
    Advertisement_Protocol = 108

    #: Expedited bandwidth request
    Expedited_bandwidth_request = 109

    #: QoS Map Set
    QoS_Map_Set = 110

    #: Roaming Consortium
    Roaming_Consortium = 111

    #: Emergency Alert
    Emergency_Alert = 112

    #: Mesh Configuration
    Mesh_Configuration = 113

    #: Mesh ID
    Mesh_ID = 114

    #: Mesh Link Metric Report
    Mesh_Link_Metric_Report = 115

    #: Congestion Notification
    Congestion_Notification = 116

    #: Mesh Peering Management
    Mesh_Peering_Management = 117

    #: Mesh Channel Switch Parameters
    Mesh_Channel_Switch_Parameters = 118

    #: Mesh Awake Window
    Mesh_Awake_Window = 119

    #: Beacon Timing
    Beacon_Timing = 120

    #: MCCAOP Setup Request
    MCCAOP_Setup_Request = 121

    #: MCCAOP Setup Reply
    MCCAOP_Setup_Reply = 122

    #: MCCAOP Advertisement
    MCCAOP_Advertisement = 123

    #: MCCAOP Teardown
    MCCAOP_Teardown = 124

    #: Gate Announcement (GANN)
    Gate_Announcement = 125

    #: Root Announcement (RANN)
    Root_Announcement = 126

    #: Extended Capability
    Extended_Capability = 127

    #: Agere proprietary
    Agere_proprietary_128 = 128

    #: Agere proprietary
    Agere_proprietary_129 = 129

    #: Path Request (PREQ)
    Path_Request = 130

    #: Path Reply (PREP)
    Path_Reply = 131

    #: Path Error (PERR)
    Path_Error = 132

    #: Cisco proprietary
    Cisco_proprietary_133 = 133

    #: Cisco proprietary
    Cisco_proprietary_134 = 134

    #: Cisco proprietary
    Cisco_proprietary_135 = 135

    #: Cisco proprietary
    Cisco_proprietary_136 = 136

    #: Proxy Update (PXU)
    Proxy_Update = 137

    #: Proxy Update Confirmation (PXUC)
    Proxy_Update_Confirmation = 138

    #: Authenticated Mesh Peering Exchange
    Authenticated_Mesh_Peering_Exchange = 139

    #: MIC
    MIC = 140

    #: Destination URI
    Destination_URI = 141

    #: U-APSD Coexistence
    U_APSD_Coexistence = 142

    #: DMG Wakeup Schedule
    DMG_Wakeup_Schedule = 143

    #: Extended Schedule
    Extended_Schedule = 144

    #: STA Availability
    STA_Availability = 145

    #: DMG TSPEC
    DMG_TSPEC = 146

    #: Next DMG AT
    Next_DMG_AT = 147

    #: DMG Capabilities
    DMG_Capabilities = 148

    #: Cisco proprietary
    Cisco_proprietary_149 = 149

    #: Cisco proprietary
    Cisco_proprietary_150 = 150

    #: DMG Operation
    DMG_Operation = 151

    #: DMG BSS Parameter Change
    DMG_BSS_Parameter_Change = 152

    #: DMG Beam refinement
    DMG_Beam_refinement = 153

    #: Channel measurement feedback
    Channel_measurement_feedback = 154

    #: Cisco proprietary
    Cisco_proprietary_155 = 155

    #: Cisco proprietary
    Cisco_proprietary_156 = 156

    #: Awake Window
    Awake_Window = 157

    #: Multi-band
    Multi_band = 158

    #: ADDBA extension
    ADDBA_extension = 159

    #: NextPCP List
    NextPCP_List = 160

    #: PCP Handover
    PCP_Handover = 161

    #: DMG Link Margin
    DMG_Link_Margin = 162

    #: Switching Stream
    Switching_Stream = 163

    #: Session Transition
    Session_Transition = 164

    #: Dynamic Tone Pairing Report
    Dynamic_Tone_Pairing_Report = 165

    #: Cluster report
    Cluster_report = 166

    #: Relay capabilities
    Relay_capabilities = 167

    #: Relay transfer parameter set
    Relay_transfer_parameter_set = 168

    #: BeamLink Maintenance
    BeamLink_Maintenance = 169

    #: Multiple MAC Sublayers
    Multiple_MAC_Sublayers = 170

    #: U-PID
    U_PID = 171

    #: DMG Link Adaptation Acknowledgement
    DMG_Link_Adaptation_Acknowledgement = 172

    #: Symbol proprietary
    Symbol_proprietary_173 = 173

    #: MCCAOP Advertisement Overview
    MCCAOP_Advertisement_Overview = 174

    #: Quiet Period Request
    Quiet_Period_Request = 175

    #: Symbol proprietary
    Symbol_proprietary_176 = 176

    #: Quiet Period Response
    Quiet_Period_Response = 177

    #: Symbol proprietary
    Symbol_proprietary_178 = 178

    #: Symbol proprietary
    Symbol_proprietary_179 = 179

    #: Reserved (for use in ISO/IEC 20011)
    Reserved_180 = 180

    #: QMF Policy
    QMF_Policy = 181

    #: ECPAC Policy
    ECPAC_Policy = 182

    #: Cluster Time Offset
    Cluster_Time_Offset = 183

    #: Intra-Access Category Priority
    Intra_Access_Category_Priority = 184

    #: SCS Descriptor
    SCS_Descriptor = 185

    #: QLoad Report
    QLoad_Report = 186

    #: HCCA TXOP Update Count
    HCCA_TXOP_Update_Count = 187

    #: Higher Layer Stream ID
    Higher_Layer_Stream_ID = 188

    #: GCR Group Address
    GCR_Group_Address = 189

    #: Antenna Sector ID Pattern
    Antenna_Sector_ID_Pattern = 190

    #: VHT Capabilities
    VHT_Capabilities = 191

    #: VHT Operation
    VHT_Operation = 192

    #: Extended BSS Load
    Extended_BSS_Load = 193

    #: Wide Bandwidth Channel Switch
    Wide_Bandwidth_Channel_Switch = 194

    #: Transmit Power Envelope
    Transmit_Power_Envelope = 195

    #: Channel Switch Wrapper
    Channel_Switch_Wrapper = 196

    #: AID
    AID = 197

    #: Quiet Channel
    Quiet_Channel = 198

    #: Operating Mode Notification
    Operating_Mode_Notification = 199

    #: UPSIM
    UPSIM = 200

    #: ReducedNeighborReport
    ReducedNeighborReport = 201

    #: TVHTOperation
    TVHTOperation = 202

    #: Reserved
    Reserved_203 = 203

    #: Device Location Information
    Device_Location_Information = 204

    #: White Space Map
    White_Space_Map = 205

    #: Fine Timing Measurement Parameters
    Fine_Timing_Measurement_Parameters = 206

    #: S1G Open-Loop Link Margin Index
    S1G_Open_Loop_Link_Margin_Index = 207

    #: RPS
    RPS = 208

    #: Page Slice
    Page_Slice = 209

    #: AID Request
    AID_Request = 210

    #: AID Response
    AID_Response = 211

    #: S1G Sector Operation
    S1G_Sector_Operation = 212

    #: S1G Beacon Compatibility
    S1G_Beacon_Compatibility = 213

    #: Short Beacon Interval
    Short_Beacon_Interval = 214

    #: Change Sequence
    Change_Sequence = 215

    #: TWT
    TWT = 216

    #: S1G Capabilities
    S1G_Capabilities = 217

    #: Philips proprietary
    Philips_proprietary = 219

    #: Subchannel Selective Transmission
    Subchannel_Selective_Transmission = 220

    #: Vendor specific
    Vendor_specific = 221

    #: Authentication Control
    Authentication_Control = 222

    #: TSF Timer Accuracy
    TSF_Timer_Accuracy = 223

    #: Relay
    Relay = 224

    #: Reachable Address
    Reachable_Address = 225

    #: Relay Discovery
    Relay_Discovery = 226

    #: Extended Length
    Extended_Length = 227

    #: AID Announcement
    AID_Announcement = 228

    #: Short Probe Response Option
    Short_Probe_Response_Option = 229

    #: Activity Specification
    Activity_Specification = 230

    #: Sectorized Group ID List
    Sectorized_Group_ID_List = 231

    #: S1G Operation
    S1G_Operation = 232

    #: Header Compression
    Header_Compression = 233

    #: SST Operation
    SST_Operation = 234

    #: MAD
    MAD = 235

    #: Relay Activation
    Relay_Activation = 236

    #: CAG Number
    CAG_Number = 237

    #: FILS Public Key
    FILS_Public_Key = 238

    #: AP-CSN
    AP_CSN = 239

    #: FILS Indication
    FILS_Indication = 240

    #: Differentiated Initial Link Setup
    Differentiated_Initial_Link_Setup = 241

    #: Fragment
    Fragment = 242

    #: Reserved
    Reserved_243 = 243

    #: RSN Extension
    RSN_Extension = 244

    #: Reserved
    Reserved_253 = 253

    #: Reserved
    Reserved_254 = 254

    #: Element ID Extension 1
    Element_ID_Extension_1 = 255

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ElementID:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
