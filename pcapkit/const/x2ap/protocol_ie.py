# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""X2AP protocol IE identifiers, 3GPP TS 36.423.
===================================================

.. module:: pcapkit.const.x2ap.protocol_ie

This module contains the constant enumeration for **X2AP protocol IE identifiers, 3GPP TS 36.423.**,
which is automatically generated from :class:`pcapkit.vendor.x2ap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] X2AP protocol IE identifiers, 3GPP TS 36.423."""

    E_RABs_Admitted_Item = 0

    E_RABs_Admitted_List = 1

    E_RAB_Item = 2

    E_RABs_NotAdmitted_List = 3

    E_RABs_ToBeSetup_Item = 4

    Cause = 5

    CellInformation = 6

    CellInformation_Item = 7

    New_eNB_UE_X2AP_ID = 9

    Old_eNB_UE_X2AP_ID = 10

    TargetCell_ID = 11

    TargeteNBtoSource_eNBTransparentContainer = 12

    TraceActivation = 13

    UE_ContextInformation = 14

    UE_HistoryInformation = 15

    UE_X2AP_ID = 16

    CriticalityDiagnostics = 17

    E_RABs_SubjectToStatusTransfer_List = 18

    E_RABs_SubjectToStatusTransfer_Item = 19

    ServedCells = 20

    GlobalENB_ID = 21

    TimeToWait = 22

    GUMMEI_ID = 23

    GUGroupIDList = 24

    ServedCellsToAdd = 25

    ServedCellsToModify = 26

    ServedCellsToDelete = 27

    Registration_Request = 28

    CellToReport = 29

    ReportingPeriodicity = 30

    CellToReport_Item = 31

    CellMeasurementResult = 32

    CellMeasurementResult_Item = 33

    GUGroupIDToAddList = 34

    GUGroupIDToDeleteList = 35

    SRVCCOperationPossible = 36

    Measurement_ID = 37

    ReportCharacteristics = 38

    ENB1_Measurement_ID = 39

    ENB2_Measurement_ID = 40

    Number_of_Antennaports = 41

    CompositeAvailableCapacityGroup = 42

    ENB1_Cell_ID = 43

    ENB2_Cell_ID = 44

    ENB2_Proposed_Mobility_Parameters = 45

    ENB1_Mobility_Parameters = 46

    ENB2_Mobility_Parameters_Modification_Range = 47

    FailureCellPCI = 48

    Re_establishmentCellECGI = 49

    FailureCellCRNTI = 50

    ShortMAC_I = 51

    SourceCellECGI = 52

    FailureCellECGI = 53

    HandoverReportType = 54

    PRACH_Configuration = 55

    MBSFN_Subframe_Info = 56

    ServedCellsToActivate = 57

    ActivatedCellList = 58

    DeactivationIndication = 59

    UE_RLF_Report_Container = 60

    ABSInformation = 61

    InvokeIndication = 62

    ABS_Status = 63

    PartialSuccessIndicator = 64

    MeasurementInitiationResult_List = 65

    MeasurementInitiationResult_Item = 66

    MeasurementFailureCause_Item = 67

    CompleteFailureCauseInformation_List = 68

    CompleteFailureCauseInformation_Item = 69

    CSG_Id = 70

    CSGMembershipStatus = 71

    MDTConfiguration = 72

    ManagementBasedMDTallowed = 74

    RRCConnSetupIndicator = 75

    NeighbourTAC = 76

    Time_UE_StayedInCell_EnhancedGranularity = 77

    RRCConnReestabIndicator = 78

    MBMS_Service_Area_List = 79

    HO_cause = 80

    TargetCellInUTRAN = 81

    MobilityInformation = 82

    SourceCellCRNTI = 83

    MultibandInfoList = 84

    M3Configuration = 85

    M4Configuration = 86

    M5Configuration = 87

    MDT_Location_Info = 88

    ManagementBasedMDTPLMNList = 89

    SignallingBasedMDTPLMNList = 90

    ReceiveStatusOfULPDCPSDUsExtended = 91

    ULCOUNTValueExtended = 92

    DLCOUNTValueExtended = 93

    eARFCNExtension = 94

    UL_EARFCNExtension = 95

    DL_EARFCNExtension = 96

    AdditionalSpecialSubframe_Info = 97

    Masked_IMEISV = 98

    IntendedULDLConfiguration = 99

    ExtendedULInterferenceOverloadInfo = 100

    RNL_Header = 101

    x2APMessage = 102

    ProSeAuthorized = 103

    ExpectedUEBehaviour = 104

    UE_HistoryInformationFromTheUE = 105

    DynamicDLTransmissionInformation = 106

    UE_RLF_Report_Container_for_extended_bands = 107

    CoMPInformation = 108

    ReportingPeriodicityRSRPMR = 109

    RSRPMRList = 110

    MeNB_UE_X2AP_ID = 111

    SeNB_UE_X2AP_ID = 112

    UE_SecurityCapabilities = 113

    SeNBSecurityKey = 114

    SeNBUEAggregateMaximumBitRate = 115

    ServingPLMN = 116

    E_RABs_ToBeAdded_List = 117

    E_RABs_ToBeAdded_Item = 118

    MeNBtoSeNBContainer = 119

    E_RABs_Admitted_ToBeAdded_List = 120

    E_RABs_Admitted_ToBeAdded_Item = 121

    SeNBtoMeNBContainer = 122

    ResponseInformationSeNBReconfComp = 123

    UE_ContextInformationSeNBModReq = 124

    E_RABs_ToBeAdded_ModReqItem = 125

    E_RABs_ToBeModified_ModReqItem = 126

    E_RABs_ToBeReleased_ModReqItem = 127

    E_RABs_Admitted_ToBeAdded_ModAckList = 128

    E_RABs_Admitted_ToBeModified_ModAckList = 129

    E_RABs_Admitted_ToBeReleased_ModAckList = 130

    E_RABs_Admitted_ToBeAdded_ModAckItem = 131

    E_RABs_Admitted_ToBeModified_ModAckItem = 132

    E_RABs_Admitted_ToBeReleased_ModAckItem = 133

    E_RABs_ToBeReleased_ModReqd = 134

    E_RABs_ToBeReleased_ModReqdItem = 135

    SCGChangeIndication = 136

    E_RABs_ToBeReleased_List_RelReq = 137

    E_RABs_ToBeReleased_RelReqItem = 138

    E_RABs_ToBeReleased_List_RelConf = 139

    E_RABs_ToBeReleased_RelConfItem = 140

    E_RABs_SubjectToCounterCheck_List = 141

    E_RABs_SubjectToCounterCheckItem = 142

    CoverageModificationList = 143

    ReportingPeriodicityCSIR = 145

    CSIReportList = 146

    UEID = 147

    enhancedRNTP = 148

    ProSeUEtoNetworkRelaying = 149

    ReceiveStatusOfULPDCPSDUsPDCP_SNlength18 = 150

    ULCOUNTValuePDCP_SNlength18 = 151

    DLCOUNTValuePDCP_SNlength18 = 152

    UE_ContextReferenceAtSeNB = 153

    UE_ContextKeptIndicator = 154

    New_eNB_UE_X2AP_ID_Extension = 155

    Old_eNB_UE_X2AP_ID_Extension = 156

    MeNB_UE_X2AP_ID_Extension = 157

    SeNB_UE_X2AP_ID_Extension = 158

    LHN_ID = 159

    FreqBandIndicatorPriority = 160

    M6Configuration = 161

    M7Configuration = 162

    Tunnel_Information_for_BBF = 163

    SIPTO_BearerDeactivationIndication = 164

    GW_TransportLayerAddress = 165

    Correlation_ID = 166

    SIPTO_Correlation_ID = 167

    SIPTO_L_GW_TransportLayerAddress = 168

    X2RemovalThreshold = 169

    CellReportingIndicator = 170

    BearerType = 171

    resumeID = 172

    UE_ContextInformationRetrieve = 173

    E_RABs_ToBeSetupRetrieve_Item = 174

    NewEUTRANCellIdentifier = 175

    V2XServicesAuthorized = 176

    OffsetOfNbiotChannelNumberToDL_EARFCN = 177

    OffsetOfNbiotChannelNumberToUL_EARFCN = 178

    AdditionalSpecialSubframeExtension_Info = 179

    BandwidthReducedSI = 180

    MakeBeforeBreakIndicator = 181

    UE_ContextReferenceAtWT = 182

    WT_UE_ContextKeptIndicator = 183

    UESidelinkAggregateMaximumBitRate = 184

    uL_GTPtunnelEndpoint = 185

    DL_scheduling_PDCCH_CCE_usage = 193

    UL_scheduling_PDCCH_CCE_usage = 194

    UEAppLayerMeasConfig = 195

    extended_e_RAB_MaximumBitrateDL = 196

    extended_e_RAB_MaximumBitrateUL = 197

    extended_e_RAB_GuaranteedBitrateDL = 198

    extended_e_RAB_GuaranteedBitrateUL = 199

    extended_uEaggregateMaximumBitRateDownlink = 200

    extended_uEaggregateMaximumBitRateUplink = 201

    NRrestrictioninEPSasSecondaryRAT = 202

    SgNBSecurityKey = 203

    SgNBUEAggregateMaximumBitRate = 204

    E_RABs_ToBeAdded_SgNBAddReqList = 205

    MeNBtoSgNBContainer = 206

    SgNB_UE_X2AP_ID = 207

    RequestedSplitSRBs = 208

    E_RABs_ToBeAdded_SgNBAddReq_Item = 209

    E_RABs_Admitted_ToBeAdded_SgNBAddReqAckList = 210

    SgNBtoMeNBContainer = 211

    AdmittedSplitSRBs = 212

    E_RABs_Admitted_ToBeAdded_SgNBAddReqAck_Item = 213

    ResponseInformationSgNBReconfComp = 214

    UE_ContextInformation_SgNBModReq = 215

    E_RABs_ToBeAdded_SgNBModReq_Item = 216

    E_RABs_ToBeModified_SgNBModReq_Item = 217

    E_RABs_ToBeReleased_SgNBModReq_Item = 218

    E_RABs_Admitted_ToBeAdded_SgNBModAckList = 219

    E_RABs_Admitted_ToBeModified_SgNBModAckList = 220

    E_RABs_Admitted_ToBeReleased_SgNBModAckList = 221

    E_RABs_Admitted_ToBeAdded_SgNBModAck_Item = 222

    E_RABs_Admitted_ToBeModified_SgNBModAck_Item = 223

    E_RABs_Admitted_ToBeReleased_SgNBModAck_Item = 224

    E_RABs_ToBeReleased_SgNBModReqdList = 225

    E_RABs_ToBeModified_SgNBModReqdList = 226

    E_RABs_ToBeReleased_SgNBModReqd_Item = 227

    E_RABs_ToBeModified_SgNBModReqd_Item = 228

    E_RABs_ToBeReleased_SgNBChaConfList = 229

    E_RABs_ToBeReleased_SgNBChaConf_Item = 230

    E_RABs_ToBeReleased_SgNBRelReqList = 231

    E_RABs_ToBeReleased_SgNBRelReq_Item = 232

    E_RABs_ToBeReleased_SgNBRelConfList = 233

    E_RABs_ToBeReleased_SgNBRelConf_Item = 234

    E_RABs_SubjectToSgNBCounterCheck_List = 235

    E_RABs_SubjectToSgNBCounterCheck_Item = 236

    RRCContainer = 237

    SRBType = 238

    Target_SgNB_ID = 239

    HandoverRestrictionList = 240

    SCGConfigurationQuery = 241

    SplitSRB = 242

    NRUeReport = 243

    InitiatingNodeType_EndcX2Setup = 244

    InitiatingNodeType_EndcConfigUpdate = 245

    RespondingNodeType_EndcX2Setup = 246

    RespondingNodeType_EndcConfigUpdate = 247

    NRUESecurityCapabilities = 248

    PDCPChangeIndication = 249

    ServedEUTRAcellsENDCX2ManagementList = 250

    CellAssistanceInformation = 251

    Globalen_gNB_ID = 252

    ServedNRcellsENDCX2ManagementList = 253

    UE_ContextReferenceAtSgNB = 254

    SecondaryRATUsageReport = 255

    ActivationID = 256

    MeNBResourceCoordinationInformation = 257

    SgNBResourceCoordinationInformation = 258

    ServedEUTRAcellsToModifyListENDCConfUpd = 259

    ServedEUTRAcellsToDeleteListENDCConfUpd = 260

    ServedNRcellsToModifyListENDCConfUpd = 261

    ServedNRcellsToDeleteListENDCConfUpd = 262

    E_RABUsageReport_Item = 263

    Old_SgNB_UE_X2AP_ID = 264

    SecondaryRATUsageReportList = 265

    SecondaryRATUsageReport_Item = 266

    ServedNRCellsToActivate = 267

    ActivatedNRCellList = 268

    SelectedPLMN = 269

    UEs_ToBeReset = 270

    UEs_Admitted_ToBeReset = 271

    RRCConfigIndication = 272

    DownlinkPacketLossRate = 273

    UplinkPacketLossRate = 274

    SubscriberProfileIDforRFP = 275

    serviceType = 276

    AerialUEsubscriptionInformation = 277

    SGNB_Addition_Trigger_Ind = 278

    MeNBCell_ID = 279

    RequestedSplitSRBsrelease = 280

    AdmittedSplitSRBsrelease = 281

    NRS_NSSS_PowerOffset = 282

    NSSS_NumOccasionDifferentPrecoder = 283

    ProtectedEUTRAResourceIndication = 284

    InitiatingNodeType_EutranrCellResourceCoordination = 285

    RespondingNodeType_EutranrCellResourceCoordination = 286

    DataTrafficResourceIndication = 287

    SpectrumSharingGroupID = 288

    ListofEUTRACellsinEUTRACoordinationReq = 289

    ListofEUTRACellsinEUTRACoordinationResp = 290

    ListofEUTRACellsinNRCoordinationReq = 291

    ListofNRCellsinNRCoordinationReq = 292

    ListofNRCellsinNRCoordinationResp = 293

    E_RABs_AdmittedToBeModified_SgNBModConfList = 294

    E_RABs_AdmittedToBeModified_SgNBModConf_Item = 295

    UEContextLevelUserPlaneActivity = 296

    ERABActivityNotifyItemList = 297

    InitiatingNodeType_EndcX2Removal = 298

    RespondingNodeType_EndcX2Removal = 299

    RLC_Status = 300

    CNTypeRestrictions = 301

    uLpDCPSnLength = 302

    BluetoothMeasurementConfiguration = 303

    WLANMeasurementConfiguration = 304

    NRrestrictionin5GS = 305

    dL_Forwarding = 306

    E_RABs_DataForwardingAddress_List = 307

    E_RABs_DataForwardingAddress_Item = 308

    Subscription_Based_UE_DifferentiationInfo = 309

    GNBOverloadInformation = 310

    dLPDCPSnLength = 311

    secondarysgNBDLGTPTEIDatPDCP = 312

    secondarymeNBULGTPTEIDatPDCP = 313

    lCID = 314

    duplicationActivation = 315

    ECGI = 316

    RLCMode_transferred = 317

    E_RABs_Admitted_ToBeReleased_SgNBRelReqAckList = 318

    E_RABs_Admitted_ToBeReleased_SgNBRelReqAck_Item = 319

    E_RABs_ToBeReleased_SgNBRelReqdList = 320

    E_RABs_ToBeReleased_SgNBRelReqd_Item = 321

    NRCGI = 322

    MeNBCoordinationAssistanceInformation = 323

    SgNBCoordinationAssistanceInformation = 324

    new_drb_ID_req = 325

    endcSONConfigurationTransfer = 326

    NRNeighbourInfoToAdd = 327

    NRNeighbourInfoToModify = 328

    DesiredActNotificationLevel = 329

    LocationInformationSgNBReporting = 330

    LocationInformationSgNB = 331

    LastNG_RANPLMNIdentity = 332

    EUTRANTraceID = 333

    additionalPLMNs_Item = 334

    InterfaceInstanceIndication = 335

    BPLMN_ID_Info_EUTRA = 336

    BPLMN_ID_Info_NR = 337

    NBIoT_UL_DL_AlignmentOffset = 338

    ERABs_transferred_to_MeNB = 339

    AdditionalRRMPriorityIndex = 340

    LowerLayerPresenceStatusChange = 341

    FastMCGRecovery_SN_to_MN = 342

    RequestedFastMCGRecoveryViaSRB3 = 343

    AvailableFastMCGRecoveryViaSRB3 = 344

    RequestedFastMCGRecoveryViaSRB3Release = 345

    ReleaseFastMCGRecoveryViaSRB3 = 346

    FastMCGRecovery_MN_to_SN = 347

    PartialListIndicator = 348

    MaximumCellListSize = 349

    MessageOversizeNotification = 350

    CellandCapacityAssistInfo = 351

    TNLConfigurationInfo = 352

    TNLA_To_Add_List = 353

    TNLA_To_Update_List = 354

    TNLA_To_Remove_List = 355

    TNLA_Setup_List = 356

    TNLA_Failed_To_Setup_List = 357

    UnlicensedSpectrumRestriction = 358

    UEContextReferenceatSourceNGRAN = 359

    EPCHandoverRestrictionListContainer = 360

    CHOinformation_REQ = 361

    CHOinformation_ACK = 362

    DAPSRequestInfo = 363

    RequestedTargetCellID = 364

    CandidateCellsToBeCancelledList = 365

    DAPSResponseInfo = 366

    ProcedureStage = 367

    CHO_DC_Indicator = 368

    Ethernet_Type = 369

    NRV2XServicesAuthorized = 370

    NRUESidelinkAggregateMaximumBitRate = 371

    PC5QoSParameters = 372

    NPRACHConfiguration = 373

    NBIoT_RLF_Report_Container = 374

    MDTConfigurationNR = 375

    PrivacyIndicator = 376

    TraceCollectionEntityIPAddress = 377

    UERadioCapabilityID = 378

    SNtriggered = 379

    CSI_RSTransmissionIndication = 380

    DLCarrierList = 381

    TargetCellInNGRAN = 382

    E_UTRAN_Node1_Measurement_ID = 383

    E_UTRAN_Node2_Measurement_ID = 384

    TDDULDLConfigurationCommonNR = 385

    CarrierList = 386

    ULCarrierList = 387

    FrequencyShift7p5khz = 388

    SSB_PositionsInBurst = 389

    NRCellPRACHConfig = 390

    CellToReport_NR_ENDC = 391

    CellToReport_NR_ENDC_Item = 392

    CellMeasurementResult_NR_ENDC = 393

    CellMeasurementResult_NR_ENDC_Item = 394

    IABNodeIndication = 395

    QoS_Mapping_Information = 396

    F1CTrafficContainer = 397

    IntendedTDD_DL_ULConfiguration_NR = 399

    UERadioCapability = 400

    CellMeasurementResult_E_UTRA_ENDC = 401

    CellMeasurementResult_E_UTRA_ENDC_Item = 402

    CellToReport_E_UTRA_ENDC = 403

    CellToReport_E_UTRA_ENDC_Item = 404

    TraceCollectionEntityURI = 405

    SFN_Offset = 406

    CHO_DC_EarlyDataForwarding = 407

    IMSvoiceEPSfallbackfrom5G = 408

    AdditionLocationInformation = 409

    DirectForwardingPathAvailability = 410

    sourceNG_RAN_node_id = 411

    SourceDLForwardingIPAddress = 412

    SourceNodeDLForwardingIPAddress = 413

    NRRAReport = 414

    SCG_UE_HistoryInformation = 415

    PSCellHistoryInformationRetrieve = 416

    MeasurementResultforNRCellsPossiblyAggregated = 417

    PSCell_UE_HistoryInformation = 418

    PSCellChangeHistory = 419

    CHOinformation_AddReq = 420

    CHOinformation_ModReq = 421

    SCGActivationStatus = 422

    SCGActivationRequest = 423

    CPAinformation_REQ = 424

    CPAinformation_REQ_ACK = 425

    CPAinformation_MOD = 426

    CPAinformation_MOD_ACK = 427

    CPACinformation_REQD = 428

    CPCinformation_REQD = 429

    CPCinformation_CONF = 430

    CPCinformation_NOTIFY = 431

    CPCupdate_MOD = 432

    Additional_Measurement_Timing_Configuration_List = 433

    ServedCellSpecificInfoReq_NR = 434

    SecurityIndication = 435

    SecurityResult = 436

    RAT_Restrictions = 437

    SCGreconfigNotification = 438

    MIMOPRBusageInformation = 439

    SensorMeasurementConfiguration = 440

    AdditionalListofForwardingGTPTunnelEndpoint = 441

    M4ReportAmount = 442

    M5ReportAmount = 443

    M6ReportAmount = 444

    M7ReportAmount = 445

    CHOTimeBasedInformation = 446

    RaReportIndicationList = 447

    PSCellListContainer = 448

    IABAuthorized = 449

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
