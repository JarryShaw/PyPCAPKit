# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""S1AP protocol IE identifiers, 3GPP TS 36.413.
===================================================

.. module:: pcapkit.const.s1ap.protocol_ie

This module contains the constant enumeration for **S1AP protocol IE identifiers, 3GPP TS 36.413.**,
which is automatically generated from :class:`pcapkit.vendor.s1ap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] S1AP protocol IE identifiers, 3GPP TS 36.413."""

    MME_UE_S1AP_ID = 0

    HandoverType = 1

    Cause = 2

    SourceID = 3

    TargetID = 4

    eNB_UE_S1AP_ID = 8

    E_RABSubjecttoDataForwardingList = 12

    E_RABtoReleaseListHOCmd = 13

    E_RABDataForwardingItem = 14

    E_RABReleaseItemBearerRelComp = 15

    E_RABToBeSetupListBearerSUReq = 16

    E_RABToBeSetupItemBearerSUReq = 17

    E_RABAdmittedList = 18

    E_RABFailedToSetupListHOReqAck = 19

    E_RABAdmittedItem = 20

    E_RABFailedtoSetupItemHOReqAck = 21

    E_RABToBeSwitchedDLList = 22

    E_RABToBeSwitchedDLItem = 23

    E_RABToBeSetupListCtxtSUReq = 24

    TraceActivation = 25

    NAS_PDU = 26

    E_RABToBeSetupItemHOReq = 27

    E_RABSetupListBearerSURes = 28

    E_RABFailedToSetupListBearerSURes = 29

    E_RABToBeModifiedListBearerModReq = 30

    E_RABModifyListBearerModRes = 31

    E_RABFailedToModifyList = 32

    E_RABToBeReleasedList = 33

    E_RABFailedToReleaseList = 34

    E_RABItem = 35

    E_RABToBeModifiedItemBearerModReq = 36

    E_RABModifyItemBearerModRes = 37

    E_RABReleaseItem = 38

    E_RABSetupItemBearerSURes = 39

    SecurityContext = 40

    HandoverRestrictionList = 41

    UEPagingID = 43

    pagingDRX = 44

    TAIList = 46

    TAIItem = 47

    E_RABFailedToSetupListCtxtSURes = 48

    E_RABReleaseItemHOCmd = 49

    E_RABSetupItemCtxtSURes = 50

    E_RABSetupListCtxtSURes = 51

    E_RABToBeSetupItemCtxtSUReq = 52

    E_RABToBeSetupListHOReq = 53

    GERANtoLTEHOInformationRes = 55

    UTRANtoLTEHOInformationRes = 57

    CriticalityDiagnostics = 58

    Global_ENB_ID = 59

    eNBname = 60

    MMEname = 61

    ServedPLMNs = 63

    SupportedTAs = 64

    TimeToWait = 65

    uEaggregateMaximumBitrate = 66

    TAI = 67

    E_RABReleaseListBearerRelComp = 69

    cdma2000PDU = 70

    cdma2000RATType = 71

    cdma2000SectorID = 72

    SecurityKey = 73

    UERadioCapability = 74

    GUMMEI_ID = 75

    E_RABInformationListItem = 78

    Direct_Forwarding_Path_Availability = 79

    UEIdentityIndexValue = 80

    cdma2000HOStatus = 83

    cdma2000HORequiredIndication = 84

    E_UTRAN_Trace_ID = 86

    RelativeMMECapacity = 87

    SourceMME_UE_S1AP_ID = 88

    Bearers_SubjectToStatusTransfer_Item = 89

    eNB_StatusTransfer_TransparentContainer = 90

    UE_associatedLogicalS1_ConnectionItem = 91

    ResetType = 92

    UE_associatedLogicalS1_ConnectionListResAck = 93

    E_RABToBeSwitchedULItem = 94

    E_RABToBeSwitchedULList = 95

    S_TMSI = 96

    cdma2000OneXRAND = 97

    RequestType = 98

    UE_S1AP_IDs = 99

    EUTRAN_CGI = 100

    OverloadResponse = 101

    cdma2000OneXSRVCCInfo = 102

    E_RABFailedToBeReleasedList = 103

    Source_ToTarget_TransparentContainer = 104

    ServedGUMMEIs = 105

    SubscriberProfileIDforRFP = 106

    UESecurityCapabilities = 107

    CSFallbackIndicator = 108

    CNDomain = 109

    E_RABReleasedList = 110

    MessageIdentifier = 111

    SerialNumber = 112

    WarningAreaList = 113

    RepetitionPeriod = 114

    NumberofBroadcastRequest = 115

    WarningType = 116

    WarningSecurityInfo = 117

    DataCodingScheme = 118

    WarningMessageContents = 119

    BroadcastCompletedAreaList = 120

    Inter_SystemInformationTransferTypeEDT = 121

    Inter_SystemInformationTransferTypeMDT = 122

    Target_ToSource_TransparentContainer = 123

    SRVCCOperationPossible = 124

    SRVCCHOIndication = 125

    NAS_DownlinkCount = 126

    CSG_Id = 127

    CSG_IdList = 128

    SONConfigurationTransferECT = 129

    SONConfigurationTransferMCT = 130

    TraceCollectionEntityIPAddress = 131

    MSClassmark2 = 132

    MSClassmark3 = 133

    RRC_Establishment_Cause = 134

    NASSecurityParametersfromE_UTRAN = 135

    NASSecurityParameterstoE_UTRAN = 136

    DefaultPagingDRX = 137

    Source_ToTarget_TransparentContainer_Secondary = 138

    Target_ToSource_TransparentContainer_Secondary = 139

    EUTRANRoundTripDelayEstimationInfo = 140

    BroadcastCancelledAreaList = 141

    ConcurrentWarningMessageIndicator = 142

    Data_Forwarding_Not_Possible = 143

    ExtendedRepetitionPeriod = 144

    CellAccessMode = 145

    CSGMembershipStatus = 146

    LPPa_PDU = 147

    Routing_ID = 148

    Time_Synchronisation_Info = 149

    PS_ServiceNotAvailable = 150

    PagingPriority = 151

    x2TNLConfigurationInfo = 152

    eNBX2ExtendedTransportLayerAddresses = 153

    GUMMEIList = 154

    GW_TransportLayerAddress = 155

    Correlation_ID = 156

    SourceMME_GUMMEI = 157

    MME_UE_S1AP_ID_2 = 158

    RegisteredLAI = 159

    RelayNode_Indicator = 160

    TrafficLoadReductionIndication = 161

    MDTConfiguration = 162

    MMERelaySupportIndicator = 163

    GWContextReleaseIndication = 164

    ManagementBasedMDTAllowed = 165

    PrivacyIndicator = 166

    Time_UE_StayedInCell_EnhancedGranularity = 167

    HO_Cause = 168

    VoiceSupportMatchIndicator = 169

    GUMMEIType = 170

    M3Configuration = 171

    M4Configuration = 172

    M5Configuration = 173

    MDT_Location_Info = 174

    MobilityInformation = 175

    Tunnel_Information_for_BBF = 176

    ManagementBasedMDTPLMNList = 177

    SignallingBasedMDTPLMNList = 178

    ULCOUNTValueExtended = 179

    DLCOUNTValueExtended = 180

    ReceiveStatusOfULPDCPSDUsExtended = 181

    ECGIListForRestart = 182

    SIPTO_Correlation_ID = 183

    SIPTO_L_GW_TransportLayerAddress = 184

    TransportInformation = 185

    LHN_ID = 186

    AdditionalCSFallbackIndicator = 187

    TAIListForRestart = 188

    UserLocationInformation = 189

    EmergencyAreaIDListForRestart = 190

    KillAllWarningMessages = 191

    Masked_IMEISV = 192

    eNBIndirectX2TransportLayerAddresses = 193

    uE_HistoryInformationFromTheUE = 194

    ProSeAuthorized = 195

    ExpectedUEBehaviour = 196

    LoggedMBSFNMDT = 197

    UERadioCapabilityForPaging = 198

    E_RABToBeModifiedListBearerModInd = 199

    E_RABToBeModifiedItemBearerModInd = 200

    E_RABNotToBeModifiedListBearerModInd = 201

    E_RABNotToBeModifiedItemBearerModInd = 202

    E_RABModifyListBearerModConf = 203

    E_RABModifyItemBearerModConf = 204

    E_RABFailedToModifyListBearerModConf = 205

    SON_Information_Report = 206

    Muting_Availability_Indication = 207

    Muting_Pattern_Information = 208

    Synchronisation_Information = 209

    E_RABToBeReleasedListBearerModConf = 210

    AssistanceDataForPaging = 211

    CellIdentifierAndCELevelForCECapableUEs = 212

    InformationOnRecommendedCellsAndENBsForPaging = 213

    RecommendedCellItem = 214

    RecommendedENBItem = 215

    ProSeUEtoNetworkRelaying = 216

    ULCOUNTValuePDCP_SNlength18 = 217

    DLCOUNTValuePDCP_SNlength18 = 218

    ReceiveStatusOfULPDCPSDUsPDCP_SNlength18 = 219

    M6Configuration = 220

    M7Configuration = 221

    PWSfailedECGIList = 222

    MME_Group_ID = 223

    Additional_GUTI = 224

    S1_Message = 225

    CSGMembershipInfo = 226

    Paging_eDRXInformation = 227

    UE_RetentionInformation = 228

    UE_Usage_Type = 230

    extended_UEIdentityIndexValue = 231

    RAT_Type = 232

    BearerType = 233

    NB_IoT_DefaultPagingDRX = 234

    E_RABFailedToResumeListResumeReq = 235

    E_RABFailedToResumeItemResumeReq = 236

    E_RABFailedToResumeListResumeRes = 237

    E_RABFailedToResumeItemResumeRes = 238

    NB_IoT_Paging_eDRXInformation = 239

    V2XServicesAuthorized = 240

    UEUserPlaneCIoTSupportIndicator = 241

    CE_mode_B_SupportIndicator = 242

    SRVCCOperationNotPossible = 243

    NB_IoT_UEIdentityIndexValue = 244

    RRC_Resume_Cause = 245

    DCN_ID = 246

    ServedDCNs = 247

    UESidelinkAggregateMaximumBitrate = 248

    DLNASPDUDeliveryAckRequest = 249

    Coverage_Level = 250

    EnhancedCoverageRestricted = 251

    UE_Level_QoS_Parameters = 252

    DL_CP_SecurityInformation = 253

    UL_CP_SecurityInformation = 254

    extended_e_RAB_MaximumBitrateDL = 255

    extended_e_RAB_MaximumBitrateUL = 256

    extended_e_RAB_GuaranteedBitrateDL = 257

    extended_e_RAB_GuaranteedBitrateUL = 258

    extended_uEaggregateMaximumBitRateDL = 259

    extended_uEaggregateMaximumBitRateUL = 260

    NRrestrictioninEPSasSecondaryRAT = 261

    UEAppLayerMeasConfig = 262

    UE_Application_Layer_Measurement_Capability = 263

    SecondaryRATDataUsageReportList = 264

    SecondaryRATDataUsageReportItem = 265

    HandoverFlag = 266

    E_RABUsageReportItem = 267

    SecondaryRATDataUsageRequest = 268

    NRUESecurityCapabilities = 269

    UnlicensedSpectrumRestriction = 270

    CE_ModeBRestricted = 271

    LTE_M_Indication = 272

    DownlinkPacketLossRate = 273

    UplinkPacketLossRate = 274

    UECapabilityInfoRequest = 275

    serviceType = 276

    AerialUEsubscriptionInformation = 277

    Subscription_Based_UE_DifferentiationInfo = 278

    EndIndication = 280

    EDT_Session = 281

    CNTypeRestrictions = 282

    PendingDataIndication = 283

    BluetoothMeasurementConfiguration = 284

    WLANMeasurementConfiguration = 285

    WarningAreaCoordinates = 286

    NRrestrictionin5GS = 287

    PSCellInformation = 288

    LastNG_RANPLMNIdentity = 290

    ConnectedengNBList = 291

    ConnectedengNBToAddList = 292

    ConnectedengNBToRemoveList = 293

    EN_DCSONConfigurationTransfer_ECT = 294

    EN_DCSONConfigurationTransfer_MCT = 295

    IMSvoiceEPSfallbackfrom5G = 296

    TimeSinceSecondaryNodeRelease = 297

    RequestTypeAdditionalInfo = 298

    AdditionalRRMPriorityIndex = 299

    ContextatSource = 300

    IAB_Authorized = 301

    IAB_Node_Indication = 302

    IAB_Supported = 303

    DataSize = 304

    Ethernet_Type = 305

    NRV2XServicesAuthorized = 306

    NRUESidelinkAggregateMaximumBitrate = 307

    PC5QoSParameters = 308

    IntersystemSONConfigurationTransferMCT = 309

    IntersystemSONConfigurationTransferECT = 310

    IntersystemMeasurementConfiguration = 311

    SourceNodeID = 312

    NB_IoT_RLF_Report_Container = 313

    UERadioCapabilityID = 314

    UERadioCapability_NR_Format = 315

    MDTConfigurationNR = 316

    DAPSRequestInfo = 317

    DAPSResponseInfoList = 318

    DAPSResponseInfoItem = 319

    NotifySourceeNB = 320

    eNB_EarlyStatusTransfer_TransparentContainer = 321

    Bearers_SubjectToEarlyStatusTransfer_Item = 322

    WUS_Assistance_Information = 323

    NB_IoT_PagingDRX = 324

    TraceCollectionEntityURI = 325

    EmergencyIndicator = 326

    UERadioCapabilityForPaging_NR_Format = 327

    SourceTransportLayerAddress = 328

    lastVisitedPSCellList = 329

    RACSIndication = 330

    PagingCause = 331

    SecurityIndication = 332

    SecurityResult = 333

    E_RABSecurityResultItem = 334

    E_RABSecurityResultList = 335

    RAT_Restrictions = 336

    UEContextReferenceatSourceeNB = 337

    LTE_NTN_TAI_Information = 339

    SourceNodeTransportLayerAddress = 340

    E_RABToBeUpdatedList = 341

    E_RABToBeUpdatedItem = 342

    SourceSNID = 343

    LoggedMDTTrigger = 344

    SensorMeasurementConfiguration = 345

    M4ReportAmount = 346

    M5ReportAmount = 347

    M6ReportAmount = 348

    M7ReportAmount = 349

    TimeBasedHandoverInformation = 350

    Bearers_SubjectToDLDiscarding_Item = 351

    Bearers_SubjectToDLDiscardingList = 352

    CoarseUELocationRequested = 353

    CoarseUELocation = 354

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
