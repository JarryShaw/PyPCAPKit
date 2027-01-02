# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""IEEE 802.11 Element ID Extensions
=======================================

.. module:: pcapkit.const.ieee802_11.element_id_extension

This module contains the constant enumeration for **IEEE 802.11 Element ID Extensions**,
which is automatically generated from :class:`pcapkit.vendor.ieee802_11.element_id_extension.ElementIDExtension`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ElementIDExtension']


class ElementIDExtension(EnumRegistry, IntEnum):
    """[ElementIDExtension] IEEE 802.11 Element ID Extensions [:ieee:`802.11-2020`, Table 9-92]"""

    #: Association Delay Info
    Association_Delay_Info = 1

    #: FILS Request Parameters
    FILS_Request_Parameters = 2

    #: FILS Key Confirmation
    FILS_Key_Confirmation = 3

    #: FILS Session
    FILS_Session = 4

    #: FILS HLP Container
    FILS_HLP_Container = 5

    #: FILS IP Address Assignment
    FILS_IP_Address_Assignment = 6

    #: Key Delivery
    Key_Delivery = 7

    #: FILS Wrapped Data
    FILS_Wrapped_Data = 8

    #: FTM Synchronization Info
    FTM_Synchronization_Info = 9

    #: Extended Request
    Extended_Request = 10

    #: Estimated Service Parameters
    Estimated_Service_Parameters = 11

    #: FILS Public Key
    FILS_Public_Key = 12

    #: Nonce
    Nonce = 13

    #: Future Channel Guidance
    Future_Channel_Guidance = 14

    #: Service Hint
    Service_Hint = 15

    #: Service Hash
    Service_Hash = 16

    #: CDMG Capabilities
    CDMG_Capabilities = 17

    #: Dynamic Bandwidth Control
    Dynamic_Bandwidth_Control = 18

    #: CDMG Extended Schedule
    CDMG_Extended_Schedule = 19

    #: SSW Report
    SSW_Report = 20

    #: Cluster Probe
    Cluster_Probe = 21

    #: Extended Cluster Report
    Extended_Cluster_Report = 22

    #: Cluster Switch Announcement
    Cluster_Switch_Announcement = 23

    #: Enhanced Beam Tracking
    Enhanced_Beam_Tracking = 24

    #: SPSH Report
    SPSH_Report = 25

    #: Clustering Interference Assessment
    Clustering_Interference_Assessment = 26

    #: 45MG Capabilities
    ElementIDExtension_45MG_Capabilities = 27

    #: 45MG Operation
    ElementIDExtension_45MG_Operation = 28

    #: Operating Mode Notification
    Operating_Mode_Notification = 29

    #: 45MG Link Margin
    ElementIDExtension_45MG_Link_Margin = 30

    #: 45MG Link Adaptation Acknowledgment
    ElementIDExtension_45MG_Link_Adaptation_Acknowledgment = 31

    #: Diffie-Hellman Parameter
    Diffie_Hellman_Parameter = 32

    #: Password identifier
    Password_identifier = 33

    #: GLK-GCR Parameter Set
    GLK_GCR_Parameter_Set = 34

    #: HE Capabilities
    HE_Capabilities = 35

    #: HE Operation
    HE_Operation = 36

    #: UORA Parameter Set
    UORA_Parameter_Set = 37

    #: MU EDCA Parameter Set
    MU_EDCA_Parameter_Set = 38

    #: Spatial Reuse Parameter Set
    Spatial_Reuse_Parameter_Set = 39

    #: GAS Extensions
    GAS_Extensions = 40

    #: NDP Feedback Report Parameter Set
    NDP_Feedback_Report_Parameter_Set = 41

    #: BSS Color Change Announcement
    BSS_Color_Change_Announcement = 42

    #: Quiet Time Period Setup
    Quiet_Time_Period_Setup = 43

    #: Vendor Specific Request
    Vendor_Specific_Request = 44

    #: ESS Report
    ESS_Report = 45

    #: OPS
    OPS = 46

    #: HE BSS Load
    HE_BSS_Load = 47

    #: WUR Capabilities
    WUR_Capabilities = 48

    #: WUR Operation
    WUR_Operation = 49

    #: WUR Mode
    WUR_Mode = 50

    #: WUR Discovery
    WUR_Discovery = 51

    #: Max Channel Switch Time
    Max_Channel_Switch_Time = 52

    #: Estimated Service Parameters Outbound
    Estimated_Service_Parameters_Outbound = 53

    #: Operating Channel Information
    Operating_Channel_Information = 54

    #: Multiple BSSID Configuration
    Multiple_BSSID_Configuration = 55

    #: Non-Inheritance
    Non_Inheritance = 56

    #: Known BSSID
    Known_BSSID = 57

    #: Short SSID List
    Short_SSID_List = 58

    #: HE 6 GHz Band Capabilities
    HE_6_GHz_Band_Capabilities = 59

    #: UL MU Power Capabilities
    UL_MU_Power_Capabilities = 60

    #: EDMG Capabilities
    EDMG_Capabilities = 61

    #: EDMG Operation
    EDMG_Operation = 62

    #: EDMG Extended Schedule
    EDMG_Extended_Schedule = 63

    #: EDMG Channel Measurement Feedback
    EDMG_Channel_Measurement_Feedback = 64

    #: EDMG Group ID Set
    EDMG_Group_ID_Set = 65

    #: EDMG BRP Request
    EDMG_BRP_Request = 66

    #: EDMG Training Field Schedule
    EDMG_Training_Field_Schedule = 67

    #: EDMG Partial Sector Level Sweep
    EDMG_Partial_Sector_Level_Sweep = 68

    #: MIMO Setup Control
    MIMO_Setup_Control = 69

    #: MIMO Poll Control
    MIMO_Poll_Control = 70

    #: MIMO Feedback Control
    MIMO_Feedback_Control = 71

    #: MIMO Selection Control
    MIMO_Selection_Control = 72

    #: EDMG Flow Control Extension Configuration
    EDMG_Flow_Control_Extension_Configuration = 73

    #: QoS Triggered Unscheduled
    QoS_Triggered_Unscheduled = 74

    #: Unsolicited Block Ack Extension
    Unsolicited_Block_Ack_Extension = 75

    #: SAR Configuration
    SAR_Configuration = 76

    #: TDD Slot Structure
    TDD_Slot_Structure = 77

    #: TDD Slot Schedule
    TDD_Slot_Schedule = 78

    #: TDD Route
    TDD_Route = 79

    #: Digital BF Feedback
    Digital_BF_Feedback = 80

    #: TDD Bandwidth Request
    TDD_Bandwidth_Request = 81

    #: TDD Synchronization
    TDD_Synchronization = 82

    #: EDMG Wide Bandwidth Channel Switch
    EDMG_Wide_Bandwidth_Channel_Switch = 83

    #: DMG Discovery Assistance
    DMG_Discovery_Assistance = 84

    #: Extended Link Measurement
    Extended_Link_Measurement = 85

    #: DMG STA Transceiver Parameters
    DMG_STA_Transceiver_Parameters = 86

    #: WUR Protection
    WUR_Protection = 87

    #: Mirrored SCS
    Mirrored_SCS = 88

    #: TCLAS Mask element
    TCLAS_Mask_element = 89

    #: Supplemental Class 2 Capabilities
    Supplemental_Class_2_Capabilities = 90

    #: OCT Source
    OCT_Source = 91

    #: Rejected Groups
    Rejected_Groups = 92

    #: Anti-Clogging Token Container
    Anti_Clogging_Token_Container = 93

    #: Secure LTF Parameters
    Secure_LTF_Parameters = 94

    #: ISTA Passive TB Ranging Measurement Report
    ISTA_Passive_TB_Ranging_Measurement_Report = 95

    #: RSTA Passive TB Ranging Measurement Report
    RSTA_Passive_TB_Ranging_Measurement_Report = 96

    #: Passive TB Ranging LCI Table element
    Passive_TB_Ranging_LCI_Table_element = 97

    #: ISTA Availability Window
    ISTA_Availability_Window = 98

    #: RSTA Availability Window
    RSTA_Availability_Window = 99

    #: PASN Parameters
    PASN_Parameters = 100

    #: Ranging Parameters
    Ranging_Parameters = 101

    #: Direction Measurement Results
    Direction_Measurement_Results = 102

    #: Multiple AOD Feedback
    Multiple_AOD_Feedback = 103

    #: Multiple Best AWV ID
    Multiple_Best_AWV_ID = 104

    #: LOS Likelihood
    LOS_Likelihood = 105

    #: EHT Operation
    EHT_Operation = 106

    #: Multi-Link
    Multi_Link = 107

    #: EHT Capabilities
    EHT_Capabilities = 108

    #: TID-To-Link Mapping
    TID_To_Link_Mapping = 109

    #: Multi-Link Traffic
    Multi_Link_Traffic = 110

    #: EBCS Parameters
    EBCS_Parameters = 111

    #: EBCS TIM
    EBCS_TIM = 112

    #: QoS Characteristics
    QoS_Characteristics = 113

    #: AKM Suite Selector element
    AKM_Suite_Selector_element = 114

    #: DMG OCB
    DMG_OCB = 115

    #: Originator Preferred MCS
    Originator_Preferred_MCS = 116

    #: Sensing Measurement Parameters
    Sensing_Measurement_Parameters = 117

    #: Sensing
    Sensing = 118

    #: SBP Parameters
    SBP_Parameters = 119

    #: DMG Sensing Capabilities
    DMG_Sensing_Capabilities = 120

    #: DMG Sensing Beam Descriptor
    DMG_Sensing_Beam_Descriptor = 121

    #: DMG Sensing Short Capabilities
    DMG_Sensing_Short_Capabilities = 122

    #: DMG Sensing Measurement Setup
    DMG_Sensing_Measurement_Setup = 123

    #: DMG Sensing Image Range Axis LUT
    DMG_Sensing_Image_Range_Axis_LUT = 124

    #: DMG Sensing Image Doppler Axis LUT
    DMG_Sensing_Image_Doppler_Axis_LUT = 125

    #: DMG Sensing Report Control
    DMG_Sensing_Report_Control = 126

    #: DMG Sensing Report
    DMG_Sensing_Report = 127

    #: BRP Sensing
    BRP_Sensing = 128

    #: DMG Passive Sensing Beacon
    DMG_Passive_Sensing_Beacon = 129

    #: DMG Beacon Sector Descriptor
    DMG_Beacon_Sector_Descriptor = 130

    #: DMG Sensing Measurement Exchange Duration
    DMG_Sensing_Measurement_Exchange_Duration = 131

    #: DMG SBP Parameters
    DMG_SBP_Parameters = 132

    #: MLO Link Information
    MLO_Link_Information = 133

    #: AID Bitmap
    AID_Bitmap = 134

    #: Bandwidth Indication
    Bandwidth_Indication = 135

    #: Known STA Identification
    Known_STA_Identification = 136

    #: Non-AP STA Regulatory Connectivity
    Non_AP_STA_Regulatory_Connectivity = 137

    #: Device ID
    Device_ID = 138

    #: IRM
    IRM = 139

    #: PASN Encrypted Data
    PASN_Encrypted_Data = 140

    #: TWT Information Extension
    TWT_Information_Extension = 141

    #: TWT Constraint Parameters
    TWT_Constraint_Parameters = 142

    #: Tunneled PASN
    Tunneled_PASN = 143

    #: PASN ID
    PASN_ID = 144

    #: Measurement ID
    Measurement_ID = 145

    #: DS MAC Address
    DS_MAC_Address = 146

    #: EPP
    EPP = 147

    #: OTA MAC Collision Warning
    OTA_MAC_Collision_Warning = 148

    #: AID List
    AID_List = 149

    #: CIP Capabilities
    CIP_Capabilities = 150

    #: UHR Operation
    UHR_Operation = 151

    #: UHR Capabilities
    UHR_Capabilities = 152

    #: MAPC
    MAPC = 153

    #: SMD Information
    SMD_Information = 154

    #: SMD BSS Transition Parameters
    SMD_BSS_Transition_Parameters = 155

    #: Extended Channel Usage
    Extended_Channel_Usage = 156

    #: UHR Mode Change
    UHR_Mode_Change = 157

    #: UHR Parameters
    UHR_Parameters = 158

    #: Tx Power Indication
    Tx_Power_Indication = 159

    #: NAI Realms Hint
    NAI_Realms_Hint = 160

    #: Supported Groups
    Supported_Groups = 161

    #: Security Profile
    Security_Profile = 162

    #: EPP Group Parameters Update
    EPP_Group_Parameters_Update = 163

    #: PoW element
    PoW_element = 164

    #: Reserved
    Reserved_165 = 165

    #: 6 GHz Extended Regulatory Info
    ElementIDExtension_6_GHz_Extended_Regulatory_Info = 166

    #: Authorization ID Anonce
    Authorization_ID_Anonce = 167

    #: Authorization ID Proof
    Authorization_ID_Proof = 168

    #: AMP Capabilities
    AMP_Capabilities = 169

    #: Reserved
    Reserved_255 = 255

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
    def _missing_(cls, value: int) -> ElementIDExtension:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
