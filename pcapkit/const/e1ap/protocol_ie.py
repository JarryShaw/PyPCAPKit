# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""E1AP protocol IE identifiers, 3GPP TS 38.463.
===================================================

.. module:: pcapkit.const.e1ap.protocol_ie

This module contains the constant enumeration for **E1AP protocol IE identifiers, 3GPP TS 38.463.**,
which is automatically generated from :class:`pcapkit.vendor.e1ap.protocol_ie.ProtocolIE`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ProtocolIE']


class ProtocolIE(EnumRegistry, IntEnum):
    """[ProtocolIE] E1AP protocol IE identifiers, 3GPP TS 38.463."""

    Cause = 0

    CriticalityDiagnostics = 1

    gNB_CU_CP_UE_E1AP_ID = 2

    gNB_CU_UP_UE_E1AP_ID = 3

    ResetType = 4

    UE_associatedLogicalE1_ConnectionItem = 5

    UE_associatedLogicalE1_ConnectionListResAck = 6

    gNB_CU_UP_ID = 7

    gNB_CU_UP_Name = 8

    gNB_CU_CP_Name = 9

    CNSupport = 10

    SupportedPLMNs = 11

    TimeToWait = 12

    SecurityInformation = 13

    UEDLAggregateMaximumBitRate = 14

    System_BearerContextSetupRequest = 15

    System_BearerContextSetupResponse = 16

    BearerContextStatusChange = 17

    System_BearerContextModificationRequest = 18

    System_BearerContextModificationResponse = 19

    System_BearerContextModificationConfirm = 20

    System_BearerContextModificationRequired = 21

    DRB_Status_List = 22

    ActivityNotificationLevel = 23

    ActivityInformation = 24

    Data_Usage_Report_List = 25

    New_UL_TNL_Information_Required = 26

    GNB_CU_CP_TNLA_To_Add_List = 27

    GNB_CU_CP_TNLA_To_Remove_List = 28

    GNB_CU_CP_TNLA_To_Update_List = 29

    GNB_CU_CP_TNLA_Setup_List = 30

    GNB_CU_CP_TNLA_Failed_To_Setup_List = 31

    DRB_To_Setup_List_EUTRAN = 32

    DRB_To_Modify_List_EUTRAN = 33

    DRB_To_Remove_List_EUTRAN = 34

    DRB_Required_To_Modify_List_EUTRAN = 35

    DRB_Required_To_Remove_List_EUTRAN = 36

    DRB_Setup_List_EUTRAN = 37

    DRB_Failed_List_EUTRAN = 38

    DRB_Modified_List_EUTRAN = 39

    DRB_Failed_To_Modify_List_EUTRAN = 40

    DRB_Confirm_Modified_List_EUTRAN = 41

    PDU_Session_Resource_To_Setup_List = 42

    PDU_Session_Resource_To_Modify_List = 43

    PDU_Session_Resource_To_Remove_List = 44

    PDU_Session_Resource_Required_To_Modify_List = 45

    PDU_Session_Resource_Setup_List = 46

    PDU_Session_Resource_Failed_List = 47

    PDU_Session_Resource_Modified_List = 48

    PDU_Session_Resource_Failed_To_Modify_List = 49

    PDU_Session_Resource_Confirm_Modified_List = 50

    DRB_To_Setup_Mod_List_EUTRAN = 51

    DRB_Setup_Mod_List_EUTRAN = 52

    DRB_Failed_Mod_List_EUTRAN = 53

    PDU_Session_Resource_Setup_Mod_List = 54

    PDU_Session_Resource_Failed_Mod_List = 55

    PDU_Session_Resource_To_Setup_Mod_List = 56

    TransactionID = 57

    Serving_PLMN = 58

    UE_Inactivity_Timer = 59

    System_GNB_CU_UP_CounterCheckRequest = 60

    DRBs_Subject_To_Counter_Check_List_EUTRAN = 61

    DRBs_Subject_To_Counter_Check_List_NG_RAN = 62

    PPI = 63

    gNB_CU_UP_Capacity = 64

    GNB_CU_UP_OverloadInformation = 65

    UEDLMaximumIntegrityProtectedDataRate = 66

    PDU_Session_To_Notify_List = 67

    PDU_Session_Resource_Data_Usage_List = 68

    SNSSAI = 69

    DataDiscardRequired = 70

    OldQoSFlowMap_ULendmarkerexpected = 71

    DRB_QoS = 72

    GNB_CU_UP_TNLA_To_Remove_List = 73

    endpoint_IP_Address_and_Port = 74

    TNLAssociationTransportLayerAddressgNBCUUP = 75

    RANUEID = 76

    GNB_DU_ID = 77

    CommonNetworkInstance = 78

    NetworkInstance = 79

    QoSFlowMappingIndication = 80

    TraceActivation = 81

    TraceID = 82

    SubscriberProfileIDforRFP = 83

    AdditionalRRMPriorityIndex = 84

    RetainabilityMeasurementsInfo = 85

    Transport_Layer_Address_Info = 86

    QoSMonitoringRequest = 87

    PDCP_StatusReportIndication = 88

    gNB_CU_CP_Measurement_ID = 89

    gNB_CU_UP_Measurement_ID = 90

    RegistrationRequest = 91

    ReportCharacteristics = 92

    ReportingPeriodicity = 93

    TNL_AvailableCapacityIndicator = 94

    HW_CapacityIndicator = 95

    RedundantCommonNetworkInstance = 96

    redundant_nG_UL_UP_TNL_Information = 97

    redundant_nG_DL_UP_TNL_Information = 98

    RedundantQosFlowIndicator = 99

    TSCTrafficCharacteristics = 100

    CNPacketDelayBudgetDownlink = 101

    CNPacketDelayBudgetUplink = 102

    ExtendedPacketDelayBudget = 103

    AdditionalPDCPduplicationInformation = 104

    RedundantPDUSessionInformation = 105

    RedundantPDUSessionInformation_used = 106

    QoS_Mapping_Information = 107

    DLUPTNLAddressToUpdateList = 108

    ULUPTNLAddressToUpdateList = 109

    NPNSupportInfo = 110

    NPNContextInfo = 111

    MDTConfiguration = 112

    ManagementBasedMDTPLMNList = 113

    TraceCollectionEntityIPAddress = 114

    PrivacyIndicator = 115

    TraceCollectionEntityURI = 116

    URIaddress = 117

    EHC_Parameters = 118

    DRBs_Subject_To_Early_Forwarding_List = 119

    DAPSRequestInfo = 120

    CHOInitiation = 121

    EarlyForwardingCOUNTReq = 122

    EarlyForwardingCOUNTInfo = 123

    AlternativeQoSParaSetList = 124

    ExtendedSliceSupportList = 125

    MCG_OfferedGBRQoSFlowInfo = 126

    Number_of_tunnels = 127

    DRB_Measurement_Results_Information_List = 128

    Extended_GNB_CU_CP_Name = 129

    Extended_GNB_CU_UP_Name = 130

    DataForwardingtoE_UTRANInformationList = 131

    QosMonitoringReportingFrequency = 132

    QoSMonitoringDisabled = 133

    AdditionalHandoverInfo = 134

    Extended_NR_CGI_Support_List = 135

    DataForwardingtoNG_RANQoSFlowInformationList = 136

    MaxCIDEHCDL = 137

    ignoreMappingRuleIndication = 138

    DirectForwardingPathAvailability = 139

    EarlyDataForwardingIndicator = 140

    QoSFlowsDRBRemapping = 141

    DataForwardingSourceIPAddress = 142

    SecurityIndicationModify = 143

    IAB_Donor_CU_UPPSKInfo = 144

    ECGI_Support_List = 145

    MDTPollutedMeasurementIndicator = 146

    M4ReportAmount = 147

    M6ReportAmount = 148

    M7ReportAmount = 149

    UESliceMaximumBitRateList = 150

    PDUSession_PairID = 151

    SurvivalTime = 152

    UDC_Parameters = 153

    SCGActivationStatus = 154

    GNB_CU_CP_MBS_E1AP_ID = 155

    GNB_CU_UP_MBS_E1AP_ID = 156

    GlobalMBSSessionID = 157

    BCBearerContextToSetup = 158

    BCBearerContextToSetupResponse = 159

    BCBearerContextToModify = 160

    BCBearerContextToModifyResponse = 161

    BCBearerContextToModifyRequired = 162

    BCBearerContextToModifyConfirm = 163

    MCBearerContextToSetup = 164

    MCBearerContextToSetupResponse = 165

    MCBearerContextToModify = 166

    MCBearerContextToModifyResponse = 167

    MCBearerContextToModifyRequired = 168

    MCBearerContextToModifyConfirm = 169

    MBSMulticastF1UContextDescriptor = 170

    gNB_CU_UP_MBS_Support_Info = 171

    SecurityIndication = 172

    SecurityResult = 173

    SDTContinueROHC = 174

    SDTindicatorSetup = 175

    SDTindicatorMod = 176

    DiscardTimerExtended = 177

    ManagementBasedMDTPLMNModificationList = 178

    MCForwardingResourceRequest = 179

    MCForwardingResourceIndication = 180

    MCForwardingResourceResponse = 181

    MCForwardingResourceRelease = 182

    MCForwardingResourceReleaseIndication = 183

    PDCP_COUNT_Reset = 184

    MBSSessionAssociatedInfoNonSupportToSupport = 185

    VersionID = 186

    InactivityInformationRequest = 187

    UEInactivityInformation = 188

    MBSAreaSessionID = 189

    Secondary_PDU_Session_Data_Forwarding_Information = 190

    MBSSessionResourceNotification = 191

    MCBearerContextInactivityTimer = 192

    MCBearerContextStatusChange = 193

    MT_SDT_Information = 194

    MT_SDT_Information_Request = 195

    SDT_data_size_threshold = 196

    SDT_data_size_threshold_Crossed = 197

    SpecialTriggeringPurpose = 198

    AssociatedSessionID = 199

    MBS_ServiceArea = 200

    PDUSetQoSParameters = 201

    N6JitterInformation = 202

    ECNMarkingorCongestionInformationReportingRequest = 203

    ECNMarkingorCongestionInformationReportingStatus = 204

    PDUSetbasedHandlingIndicator = 205

    IndirectPathIndication = 206

    F1UTunnelNotEstablished = 207

    F1U_TNL_InfoToAdd_List = 208

    F1U_TNL_InfoAdded_List = 209

    F1U_TNL_InfoToAddOrModify_List = 210

    F1U_TNL_InfoAddedOrModified_List = 211

    F1U_TNL_InfoToRelease_List = 212

    BroadcastF1U_ContextReferenceE1 = 213

    PSIbasedDiscardTimer = 214

    UserPlaneErrorIndicator = 215

    MaximumDataBurstVolume = 216

    BCBearerContextNGU_TNLInfoatNGRAN_Request = 217

    PDCPSNGapReport = 218

    UserPlaneFailureIndication = 219

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`).

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ProtocolIE:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
