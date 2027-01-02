# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""XnAP protocol IE identifiers, 3GPP TS 38.423.
===================================================

.. module:: pcapkit.const.xnap.protocol_ie

This module contains the constant enumeration for **XnAP protocol IE identifiers, 3GPP TS 38.423.**,
which is automatically generated from :class:`pcapkit.vendor.xnap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] XnAP protocol IE identifiers, 3GPP TS 38.423."""

    ActivatedServedCells = 0

    ActivationIDforCellActivation = 1

    admittedSplitSRB = 2

    admittedSplitSRBrelease = 3

    AMF_Region_Information = 4

    AssistanceDataForRANPaging = 5

    BearersSubjectToCounterCheck = 6

    Cause = 7

    cellAssistanceInfo_NR = 8

    ConfigurationUpdateInitiatingNodeChoice = 9

    CriticalityDiagnostics = 10

    XnUAddressInfoperPDUSession_List = 11

    DRBsSubjectToStatusTransfer_List = 12

    ExpectedUEBehaviour = 13

    GlobalNG_RAN_node_ID = 14

    GUAMI = 15

    indexToRatFrequSelectionPriority = 16

    initiatingNodeType_ResourceCoordRequest = 17

    List_of_served_cells_E_UTRA = 18

    List_of_served_cells_NR = 19

    LocationReportingInformation = 20

    MAC_I = 21

    MaskedIMEISV = 22

    M_NG_RANnodeUEXnAPID = 23

    MN_to_SN_Container = 24

    MobilityRestrictionList = 25

    new_NG_RAN_Cell_Identity = 26

    newNG_RANnodeUEXnAPID = 27

    UEReportRRCTransfer = 28

    oldNG_RANnodeUEXnAPID = 29

    OldtoNewNG_RANnodeResumeContainer = 30

    PagingDRX = 31

    PCellID = 32

    PDCPChangeIndication = 33

    PDUSessionAdmittedAddedAddReqAck = 34

    PDUSessionAdmittedModSNModConfirm = 35

    PDUSessionAdmitted_SNModResponse = 36

    PDUSessionNotAdmittedAddReqAck = 37

    PDUSessionNotAdmitted_SNModResponse = 38

    PDUSessionReleasedList_RelConf = 39

    PDUSessionReleasedSNModConfirm = 40

    PDUSessionResourcesActivityNotifyList = 41

    PDUSessionResourcesAdmitted_List = 42

    PDUSessionResourcesNotAdmitted_List = 43

    PDUSessionResourcesNotifyList = 44

    PDUSession_SNChangeConfirm_List = 45

    PDUSession_SNChangeRequired_List = 46

    PDUSessionToBeAddedAddReq = 47

    PDUSessionToBeModifiedSNModRequired = 48

    PDUSessionToBeReleasedList_RelRqd = 49

    PDUSessionToBeReleased_RelReq = 50

    PDUSessionToBeReleasedSNModRequired = 51

    RANPagingArea = 52

    PagingPriority = 53

    requestedSplitSRB = 54

    requestedSplitSRBrelease = 55

    ResetRequestTypeInfo = 56

    ResetResponseTypeInfo = 57

    RespondingNodeTypeConfigUpdateAck = 58

    respondingNodeType_ResourceCoordResponse = 59

    ResponseInfo_ReconfCompl = 60

    RRCConfigIndication = 61

    RRCResumeCause = 62

    SCGConfigurationQuery = 63

    selectedPLMN = 64

    ServedCellsToActivate = 65

    servedCellsToUpdate_E_UTRA = 66

    ServedCellsToUpdateInitiatingNodeChoice = 67

    servedCellsToUpdate_NR = 68

    s_ng_RANnode_SecurityKey = 69

    S_NG_RANnodeUE_AMBR = 70

    S_NG_RANnodeUEXnAPID = 71

    SN_to_MN_Container = 72

    sourceNG_RANnodeUEXnAPID = 73

    SplitSRB_RRCTransfer = 74

    TAISupport_list = 75

    TimeToWait = 76

    Target2SourceNG_RANnodeTranspContainer = 77

    targetCellGlobalID = 78

    targetNG_RANnodeUEXnAPID = 79

    target_S_NG_RANnodeID = 80

    TraceActivation = 81

    UEContextID = 82

    UEContextInfoHORequest = 83

    UEContextInfoRetrUECtxtResp = 84

    UEContextInfo_SNModRequest = 85

    UEContextKeptIndicator = 86

    UEContextRefAtSN_HORequest = 87

    UEHistoryInformation = 88

    UEIdentityIndexValue = 89

    UERANPagingIdentity = 90

    UESecurityCapabilities = 91

    UserPlaneTrafficActivityReport = 92

    XnRemovalThreshold = 93

    DesiredActNotificationLevel = 94

    AvailableDRBIDs = 95

    AdditionalDRBIDs = 96

    SpareDRBIDs = 97

    RequiredNumberOfDRBIDs = 98

    TNLA_To_Add_List = 99

    TNLA_To_Update_List = 100

    TNLA_To_Remove_List = 101

    TNLA_Setup_List = 102

    TNLA_Failed_To_Setup_List = 103

    PDUSessionToBeReleased_RelReqAck = 104

    S_NG_RANnodeMaxIPDataRate_UL = 105

    PDUSessionResourceSecondaryRATUsageList = 107

    Additional_UL_NG_U_TNLatUPF_List = 108

    SecondarydataForwardingInfoFromTarget_List = 109

    LocationInformationSNReporting = 110

    LocationInformationSN = 111

    LastE_UTRANPLMNIdentity = 112

    S_NG_RANnodeMaxIPDataRate_DL = 113

    MaxIPrate_DL = 114

    SecurityResult = 115

    S_NSSAI = 116

    MR_DC_ResourceCoordinationInfo = 117

    AMF_Region_Information_To_Add = 118

    AMF_Region_Information_To_Delete = 119

    OldQoSFlowMap_ULendmarkerexpected = 120

    RANPagingFailure = 121

    UERadioCapabilityForPaging = 122

    PDUSessionDataForwarding_SNModResponse = 123

    DRBsNotAdmittedSetupModifyList = 124

    Secondary_MN_Xn_U_TNLInfoatM = 125

    NE_DC_TDM_Pattern = 126

    PDUSessionCommonNetworkInstance = 127

    BPLMN_ID_Info_EUTRA = 128

    BPLMN_ID_Info_NR = 129

    InterfaceInstanceIndication = 130

    S_NG_RANnode_Addition_Trigger_Ind = 131

    DefaultDRB_Allowed = 132

    DRB_IDs_takenintouse = 133

    SplitSessionIndicator = 134

    CNTypeRestrictionsForEquivalent = 135

    CNTypeRestrictionsForServing = 136

    DRBs_transferred_to_MN = 137

    ULForwardingProposal = 138

    EndpointIPAddressAndPort = 139

    IntendedTDD_DL_ULConfiguration_NR = 140

    TNLConfigurationInfo = 141

    PartialListIndicator_NR = 142

    MessageOversizeNotification = 143

    CellAndCapacityAssistanceInfo_NR = 144

    NG_RANTraceID = 145

    NonGBRResources_Offered = 146

    FastMCGRecoveryRRCTransfer_SN_to_MN = 147

    RequestedFastMCGRecoveryViaSRB3 = 148

    AvailableFastMCGRecoveryViaSRB3 = 149

    RequestedFastMCGRecoveryViaSRB3Release = 150

    ReleaseFastMCGRecoveryViaSRB3 = 151

    FastMCGRecoveryRRCTransfer_MN_to_SN = 152

    ExtendedRATRestrictionInformation = 153

    QoSMonitoringRequest = 154

    FiveGCMobilityRestrictionListContainer = 155

    PartialListIndicator_EUTRA = 156

    CellAndCapacityAssistanceInfo_EUTRA = 157

    CHOinformation_Req = 158

    CHOinformation_Ack = 159

    targetCellsToCancel = 160

    requestedTargetCellGlobalID = 161

    procedureStage = 162

    DAPSRequestInfo = 163

    DAPSResponseInfo_List = 164

    CHO_MRDC_Indicator = 165

    OffsetOfNbiotChannelNumberToDL_EARFCN = 166

    OffsetOfNbiotChannelNumberToUL_EARFCN = 167

    NBIoT_UL_DL_AlignmentOffset = 168

    LTEV2XServicesAuthorized = 169

    NRV2XServicesAuthorized = 170

    LTEUESidelinkAggregateMaximumBitRate = 171

    NRUESidelinkAggregateMaximumBitRate = 172

    PC5QoSParameters = 173

    AlternativeQoSParaSetList = 174

    CurrentQoSParaSetIndex = 175

    MobilityInformation = 176

    InitiatingCondition_FailureIndication = 177

    UEHistoryInformationFromTheUE = 178

    HandoverReportType = 179

    HandoverCause = 180

    SourceCellCGI = 181

    TargetCellCGI = 182

    ReEstablishmentCellCGI = 183

    TargetCellinEUTRAN = 184

    SourceCellCRNTI = 185

    UERLFReportContainer = 186

    NGRAN_Node1_Measurement_ID = 187

    NGRAN_Node2_Measurement_ID = 188

    RegistrationRequest = 189

    ReportCharacteristics = 190

    CellToReport = 191

    ReportingPeriodicity = 192

    CellMeasurementResult = 193

    NG_RANnode1CellID = 194

    NG_RANnode2CellID = 195

    NG_RANnode1MobilityParameters = 196

    NG_RANnode2ProposedMobilityParameters = 197

    MobilityParametersModificationRange = 198

    TDDULDLConfigurationCommonNR = 199

    CarrierList = 200

    ULCarrierList = 201

    FrequencyShift7p5khz = 202

    SSB_PositionsInBurst = 203

    NRCellPRACHConfig = 204

    RAReport = 205

    IABNodeIndication = 206

    Redundant_UL_NG_U_TNLatUPF = 207

    CNPacketDelayBudgetDownlink = 208

    CNPacketDelayBudgetUplink = 209

    Additional_Redundant_UL_NG_U_TNLatUPF_List = 210

    RedundantCommonNetworkInstance = 211

    TSCTrafficCharacteristics = 212

    RedundantQoSFlowIndicator = 213

    Redundant_DL_NG_U_TNLatNG_RAN = 214

    ExtendedPacketDelayBudget = 215

    Additional_PDCP_Duplication_TNL_List = 216

    RedundantPDUSessionInformation = 217

    UsedRSNInformation = 218

    RLCDuplicationInformation = 219

    NPN_Broadcast_Information = 220

    NPNPagingAssistanceInformation = 221

    NPNMobilityInformation = 222

    NPN_Support = 223

    MDT_Configuration = 224

    MDTPLMNList = 225

    TraceCollectionEntityURI = 226

    UERadioCapabilityID = 227

    CSI_RSTransmissionIndication = 228

    SNTriggered = 229

    DLCarrierList = 230

    ExtendedTAISliceSupportList = 231

    cellAssistanceInfo_EUTRA = 232

    ConfiguredTACIndication = 233

    secondary_SN_UL_PDCP_UP_TNLInfo = 234

    pdcpDuplicationConfiguration = 235

    duplicationActivation = 236

    NPRACHConfiguration = 237

    QosMonitoringReportingFrequency = 238

    QoSFlowsMappedtoDRB_SetupResponse_MNterminated = 239

    DL_scheduling_PDCCH_CCE_usage = 240

    UL_scheduling_PDCCH_CCE_usage = 241

    SFN_Offset = 242

    QoSMonitoringDisabled = 243

    ExtendedUEIdentityIndexValue = 244

    EUTRAPagingeDRXInformation = 245

    CHO_MRDC_EarlyDataForwarding = 246

    SCGIndicator = 247

    UESpecificDRX = 248

    PDUSessionExpectedUEActivityBehaviour = 249

    QoS_Mapping_Information = 250

    AdditionLocationInformation = 251

    dataForwardingInfoFromTargetE_UTRANnode = 252

    DirectForwardingPathAvailability = 253

    SourceNG_RAN_node_ID = 254

    SourceDLForwardingIPAddress = 255

    SourceNodeDLForwardingIPAddress = 256

    ExtendedReportIntervalMDT = 257

    SecurityIndication = 258

    RRCConnReestab_Indicator = 259

    TargetNodeID = 260

    ManagementBasedMDTPLMNList = 261

    PrivacyIndicator = 262

    TraceCollectionEntityIPAddress = 263

    M4ReportAmount = 264

    M5ReportAmount = 265

    M6ReportAmount = 266

    M7ReportAmount = 267

    BeamMeasurementIndicationM1 = 268

    MBS_Session_ID = 269

    UEIdentityIndexList_MBSGroupPaging = 270

    MulticastRANPagingArea = 271

    Supported_MBS_FSA_ID_List = 272

    MBS_SessionInformation_List = 273

    MBS_SessionInformationResponse_List = 274

    MBS_SessionAssociatedInformation = 275

    SuccessfulHOReportInformation = 276

    SliceRadioResourceStatus_List = 277

    CompositeAvailableCapacitySupplementaryUplink = 278

    SCGUEHistoryInformation = 279

    SSBOffsets_List = 280

    NG_RANnode2SSBOffsetModificationRange = 281

    Coverage_Modification_List = 282

    NR_U_Channel_List = 283

    SourcePSCellCGI = 284

    FailedPSCellCGI = 285

    SCGFailureReportContainer = 286

    SNMobilityInformation = 287

    SourcePSCellID = 288

    SuitablePSCellCGI = 289

    PSCellChangeHistory = 290

    CHOConfiguration = 291

    NR_U_ChannelInfo_List = 292

    PSCellHistoryInformationRetrieve = 293

    NG_RANnode2SSBOffsetsModificationRange = 294

    MIMOPRBusageInformation = 295

    F1CTrafficContainer = 296

    IAB_MT_Cell_List = 297

    NoPDUSessionIndication = 298

    IAB_TNL_Address_Request = 299

    IAB_TNL_Address_Response = 300

    TrafficToBeAddedList = 301

    TrafficToBeModifiedList = 302

    TrafficToBeReleaseInformation = 303

    TrafficAddedList = 304

    TrafficModifiedList = 305

    TrafficNotAddedList = 306

    TrafficNotModifiedList = 307

    TrafficRequiredToBeModifiedList = 308

    TrafficRequiredModifiedList = 309

    TrafficReleasedList = 310

    IABTNLAddressToBeAdded = 311

    IABTNLAddressToBeReleasedList = 312

    nonF1_Terminating_IAB_DonorUEXnAPID = 313

    F1_Terminating_IAB_DonorUEXnAPID = 314

    BoundaryNodeCellsList = 315

    ParentNodeCellsList = 316

    tdd_GNB_DU_Cell_Resource_Configuration = 317

    UL_GNB_DU_Cell_Resource_Configuration = 318

    DL_GNB_DU_Cell_Resource_Configuration = 319

    permutation = 320

    IABTNLAddressException = 321

    CHOinformation_AddReq = 322

    CHOinformation_ModReq = 323

    SurvivalTime = 324

    TimeSynchronizationAssistanceInformation = 325

    SCGActivationRequest = 326

    SCGActivationStatus = 327

    CPAInformationRequest = 328

    CPAInformationAck = 329

    CPCInformationRequired = 330

    CPCInformationConfirm = 331

    CPAInformationModReq = 332

    CPAInformationModReqAck = 333

    CPC_DataForwarding_Indicator = 334

    CPCInformationUpdate = 335

    CPACInformationModRequired = 336

    QMCConfigInfo = 337

    ProtocolIE_ID338_NotToBeUsed = 338

    Additional_Measurement_Timing_Configuration_List = 339

    PDUSession_PairID = 340

    Local_NG_RAN_Node_Identifier = 341

    Neighbour_NG_RAN_Node_List = 342

    Local_NG_RAN_Node_Identifier_Removal = 343

    FiveGProSeAuthorized = 344

    FiveGProSePC5QoSParameters = 345

    FiveGProSeUEPC5AggregateMaximumBitRate = 346

    ServedCellSpecificInfoReq_NR = 347

    NRPagingeDRXInformation = 348

    NRPagingeDRXInformationforRRCINACTIVE = 349

    Redcap_Bcast_Information = 350

    SDTSupportRequest = 351

    SDT_SRB_between_NewNode_OldNode = 352

    SDT_Termination_Request = 353

    SDTPartialUEContextInfo = 354

    SDTDataForwardingDRBList = 355

    PagingCause = 356

    PEIPSassistanceInformation = 357

    UESliceMaximumBitRateList = 358

    S_NG_RANnodeUE_Slice_MBR = 359

    PositioningInformation = 360

    UEAssistantIdentifier = 361

    ManagementBasedMDTPLMNModificationList = 362

    F1_terminatingIAB_donorIndicator = 363

    TAINSAGSupportList = 364

    SCGreconfigNotification = 365

    earlyMeasurement = 366

    BeamMeasurementsReportConfiguration = 367

    CoverageModificationCause = 368

    AdditionalListofPDUSessionResourceChangeConfirmInfo_SNterminated = 369

    UERLFReportContainerLTEExtension = 370

    ExcessPacketDelayThresholdConfiguration = 371

    HashedUEIdentityIndexValue = 372

    QosFlowMappingIndication = 373

    Full_and_Short_I_RNTI_Profile_List = 374

    MBS_DataForwarding_Indicator = 375

    IABAuthorizationStatus = 376

    EquivalentSNPNs = 377

    SelectedNID = 378

    MT_SDT_Information = 379

    PosPartialUEContextInfo = 380

    SRSConfiguration = 381

    CHOTimeBasedInformation = 382

    ChannelOccupancyTimePercentageUL = 383

    EnergyDetectionThresholdUL = 384

    SuccessfulPSCellChangeReportInformation = 385

    PSCellListContainer = 386

    RadioResourceStatusNR_U = 387

    CPACConfiguration = 388

    RaReportIndicationList = 389

    SPRAvailability = 390

    DLLBTFailureInformationRequest = 391

    DLLBTFailureInformationList = 392

    TargetCellCRNTI = 393

    TimeSinceFailure = 394

    AerialUESubscriptionInformation = 395

    LTEA2XServicesAuthorized = 396

    NRA2XServicesAuthorized = 397

    LTEA2XUEPC5AggregateMaximumBitRate = 398

    NRA2XUEPC5AggregateMaximumBitRate = 399

    A2XPC5QoSParameters = 400

    CellBasedUETrajectoryPrediction = 401

    DataCollectionID = 402

    RequestedPredictionTime = 403

    NodeMeasurementInitiationResult_List = 404

    CellMeasurementInitiationResult_List = 405

    UEAssociatedInfoResult_List = 406

    ProtocolIE_ID_407_not_to_be_used = 407

    UETrajectoryCollectionConfiguration = 408

    UEPerformanceCollectionConfiguration = 409

    CellMeasurementResultForDataCollection_List = 410

    CellToReportForDataCollection_List = 411

    FiveGProSeLayer2Multipath = 412

    FiveGProSeLayer2UEtoUERelay = 413

    FiveGProSeLayer2UEtoUERemote = 414

    CandidateRelayUEInfoList = 415

    NRCellsAndSSBsList = 416

    ActivatedNRCellsAndSSBsList = 417

    ClockQualityReportingControlInfo = 418

    CapabilityForBATAdaptation = 419

    PNI_NPN_AreaScopeofMDT = 420

    PNI_NPNBasedMDT = 421

    SNPN_CellBasedMDT = 422

    SNPN_TAIBasedMDT = 423

    SNPN_BasedMDT = 424

    S_CPAC_Request = 425

    S_CPAC_Request_Info = 426

    S_CPAC_ReferenceConfigRequest = 427

    S_CPAC_InterSN_ExecutionNotify = 428

    S_CPAC_dataforwardinginfofromSource = 429

    CPACcandidatePSCells_wotherInfo_list = 430

    eRedcap_Bcast_Information = 431

    NRPagingLongeDRXInformationforRRCINACTIVE = 432

    MBS_AssistanceInformation = 433

    QMCCoordinationRequest = 434

    QMCCoordinationResponse = 435

    QoE_Measurement_Results = 436

    MBSCommServiceType = 437

    AssistanceInformationQoE_Meas = 438

    ProtocolIE_ID_439_not_to_be_used = 439

    QoERVQoEReportingPaths = 440

    Src_SN_to_Tgt_SNQMCInfoInquiry = 441

    DirectForwardingPathAvailabilityWithSourceMN = 442

    CHO_Maxnoof_CondReconfig = 443

    accessed_PSCellID = 444

    conditional_Reconfig_ToCancel_List = 445

    CHOinformation_AddReqAck = 446

    CHO_CPAC_Info = 447

    PDUSetQoSParameters = 448

    N6JitterInformation = 449

    ECNMarkingorCongestionInformationReportingRequest = 450

    PDUSetbasedHandlingIndicator = 451

    TAISliceUnavailableCellList = 452

    MobileIAB_AuthorizationStatus = 453

    MIAB_MT_BAP_Address = 454

    MobileIABCell = 455

    sk_Counter = 456

    Source_M_NG_RANnodeID = 457

    ProtocolIE_ID458_NotToBeUsed = 458

    SourceSN_to_TargetSN_QMCInfo = 459

    RegistrationRequestForDataCollection = 460

    ReportCharacteristicsForDataCollection = 461

    ReportingPeriodicityForDataCollection = 462

    NodeAssociatedInfoResult = 463

    SLPositioning_Ranging_Services_Info = 464

    XR_Bcast_Information = 465

    PDUSessionsListToBeReleased_UPError = 466

    MaximumDataBurstVolume = 467

    CPAC_Preparation_Type = 468

    UserPlaneFailureIndication = 469

    MN_only_MDT_collection = 470

    BarringExemptionforEmerCallInfo = 471

    Transmission_Bandwidth_asymmetric = 472

    SRSPositioningConfigOrActivationRequest = 473

    NRPPaPositioningInformation = 474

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
