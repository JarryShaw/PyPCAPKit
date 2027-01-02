# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""F1AP protocol IE identifiers, 3GPP TS 38.473.
===================================================

.. module:: pcapkit.const.f1ap.protocol_ie

This module contains the constant enumeration for **F1AP protocol IE identifiers, 3GPP TS 38.473.**,
which is automatically generated from :class:`pcapkit.vendor.f1ap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] F1AP protocol IE identifiers, 3GPP TS 38.473."""

    Cause = 0

    Cells_Failed_to_be_Activated_List = 1

    Cells_Failed_to_be_Activated_List_Item = 2

    Cells_to_be_Activated_List = 3

    Cells_to_be_Activated_List_Item = 4

    Cells_to_be_Deactivated_List = 5

    Cells_to_be_Deactivated_List_Item = 6

    CriticalityDiagnostics = 7

    CUtoDURRCInformation = 9

    DRBs_FailedToBeModified_Item = 12

    DRBs_FailedToBeModified_List = 13

    DRBs_FailedToBeSetup_Item = 14

    DRBs_FailedToBeSetup_List = 15

    DRBs_FailedToBeSetupMod_Item = 16

    DRBs_FailedToBeSetupMod_List = 17

    DRBs_ModifiedConf_Item = 18

    DRBs_ModifiedConf_List = 19

    DRBs_Modified_Item = 20

    DRBs_Modified_List = 21

    DRBs_Required_ToBeModified_Item = 22

    DRBs_Required_ToBeModified_List = 23

    DRBs_Required_ToBeReleased_Item = 24

    DRBs_Required_ToBeReleased_List = 25

    DRBs_Setup_Item = 26

    DRBs_Setup_List = 27

    DRBs_SetupMod_Item = 28

    DRBs_SetupMod_List = 29

    DRBs_ToBeModified_Item = 30

    DRBs_ToBeModified_List = 31

    DRBs_ToBeReleased_Item = 32

    DRBs_ToBeReleased_List = 33

    DRBs_ToBeSetup_Item = 34

    DRBs_ToBeSetup_List = 35

    DRBs_ToBeSetupMod_Item = 36

    DRBs_ToBeSetupMod_List = 37

    DRXCycle = 38

    DUtoCURRCInformation = 39

    gNB_CU_UE_F1AP_ID = 40

    gNB_DU_UE_F1AP_ID = 41

    gNB_DU_ID = 42

    GNB_DU_Served_Cells_Item = 43

    gNB_DU_Served_Cells_List = 44

    gNB_DU_Name = 45

    ProtocolIE_ID_46_not_to_be_used = 46

    oldgNB_DU_UE_F1AP_ID = 47

    ResetType = 48

    ResourceCoordinationTransferContainer = 49

    RRCContainer = 50

    SCell_ToBeRemoved_Item = 51

    SCell_ToBeRemoved_List = 52

    SCell_ToBeSetup_Item = 53

    SCell_ToBeSetup_List = 54

    SCell_ToBeSetupMod_Item = 55

    SCell_ToBeSetupMod_List = 56

    Served_Cells_To_Add_Item = 57

    Served_Cells_To_Add_List = 58

    Served_Cells_To_Delete_Item = 59

    Served_Cells_To_Delete_List = 60

    Served_Cells_To_Modify_Item = 61

    Served_Cells_To_Modify_List = 62

    SpCell_ID = 63

    SRBID = 64

    SRBs_FailedToBeSetup_Item = 65

    SRBs_FailedToBeSetup_List = 66

    SRBs_FailedToBeSetupMod_Item = 67

    SRBs_FailedToBeSetupMod_List = 68

    SRBs_Required_ToBeReleased_Item = 69

    SRBs_Required_ToBeReleased_List = 70

    SRBs_ToBeReleased_Item = 71

    SRBs_ToBeReleased_List = 72

    SRBs_ToBeSetup_Item = 73

    SRBs_ToBeSetup_List = 74

    SRBs_ToBeSetupMod_Item = 75

    SRBs_ToBeSetupMod_List = 76

    TimeToWait = 77

    TransactionID = 78

    TransmissionActionIndicator = 79

    UE_associatedLogicalF1_ConnectionItem = 80

    UE_associatedLogicalF1_ConnectionListResAck = 81

    gNB_CU_Name = 82

    SCell_FailedtoSetup_List = 83

    SCell_FailedtoSetup_Item = 84

    SCell_FailedtoSetupMod_List = 85

    SCell_FailedtoSetupMod_Item = 86

    RRCReconfigurationCompleteIndicator = 87

    Cells_Status_Item = 88

    Cells_Status_List = 89

    Candidate_SpCell_List = 90

    Candidate_SpCell_Item = 91

    Potential_SpCell_List = 92

    Potential_SpCell_Item = 93

    FullConfiguration = 94

    C_RNTI = 95

    SpCellULConfigured = 96

    InactivityMonitoringRequest = 97

    InactivityMonitoringResponse = 98

    DRB_Activity_Item = 99

    DRB_Activity_List = 100

    EUTRA_NR_CellResourceCoordinationReq_Container = 101

    EUTRA_NR_CellResourceCoordinationReqAck_Container = 102

    Protected_EUTRA_Resources_List = 105

    RequestType = 106

    ServCellIndex = 107

    RAT_FrequencyPriorityInformation = 108

    ExecuteDuplication = 109

    NRCGI = 111

    PagingCell_Item = 112

    PagingCell_List = 113

    PagingDRX = 114

    PagingPriority = 115

    SItype_List = 116

    UEIdentityIndexValue = 117

    gNB_CUSystemInformation = 118

    HandoverPreparationInformation = 119

    GNB_CU_TNL_Association_To_Add_Item = 120

    GNB_CU_TNL_Association_To_Add_List = 121

    GNB_CU_TNL_Association_To_Remove_Item = 122

    GNB_CU_TNL_Association_To_Remove_List = 123

    GNB_CU_TNL_Association_To_Update_Item = 124

    GNB_CU_TNL_Association_To_Update_List = 125

    MaskedIMEISV = 126

    PagingIdentity = 127

    DUtoCURRCContainer = 128

    Cells_to_be_Barred_List = 129

    Cells_to_be_Barred_Item = 130

    TAISliceSupportList = 131

    GNB_CU_TNL_Association_Setup_List = 132

    GNB_CU_TNL_Association_Setup_Item = 133

    GNB_CU_TNL_Association_Failed_To_Setup_List = 134

    GNB_CU_TNL_Association_Failed_To_Setup_Item = 135

    DRB_Notify_Item = 136

    DRB_Notify_List = 137

    ProtocolIE_ID_138_not_to_be_used = 138

    RANAC = 139

    PWSSystemInformation = 140

    RepetitionPeriod = 141

    NumberofBroadcastRequest = 142

    Cells_To_Be_Broadcast_List = 144

    Cells_To_Be_Broadcast_Item = 145

    Cells_Broadcast_Completed_List = 146

    Cells_Broadcast_Completed_Item = 147

    Broadcast_To_Be_Cancelled_List = 148

    Broadcast_To_Be_Cancelled_Item = 149

    Cells_Broadcast_Cancelled_List = 150

    Cells_Broadcast_Cancelled_Item = 151

    NR_CGI_List_For_Restart_List = 152

    NR_CGI_List_For_Restart_Item = 153

    PWS_Failed_NR_CGI_List = 154

    PWS_Failed_NR_CGI_Item = 155

    ConfirmedUEID = 156

    Cancel_all_Warning_Messages_Indicator = 157

    GNB_DU_UE_AMBR_UL = 158

    DRXConfigurationIndicator = 159

    RLC_Status = 160

    DLPDCPSNLength = 161

    GNB_DUConfigurationQuery = 162

    MeasurementTimingConfiguration = 163

    DRB_Information = 164

    ServingPLMN = 165

    Protected_EUTRA_Resources_Item = 168

    GNB_CU_RRC_Version = 170

    GNB_DU_RRC_Version = 171

    GNBDUOverloadInformation = 172

    CellGroupConfig = 173

    RLCFailureIndication = 174

    UplinkTxDirectCurrentListInformation = 175

    DC_Based_Duplication_Configured = 176

    DC_Based_Duplication_Activation = 177

    SULAccessIndication = 178

    AvailablePLMNList = 179

    PDUSessionID = 180

    ULPDUSessionAggregateMaximumBitRate = 181

    ServingCellMO = 182

    QoSFlowMappingIndication = 183

    RRCDeliveryStatusRequest = 184

    RRCDeliveryStatus = 185

    BearerTypeChange = 186

    RLCMode = 187

    Duplication_Activation = 188

    Dedicated_SIDelivery_NeededUE_List = 189

    Dedicated_SIDelivery_NeededUE_Item = 190

    DRX_LongCycleStartOffset = 191

    ULPDCPSNLength = 192

    SelectedBandCombinationIndex = 193

    SelectedFeatureSetEntryIndex = 194

    ResourceCoordinationTransferInformation = 195

    ExtendedServedPLMNs_List = 196

    ExtendedAvailablePLMN_List = 197

    Associated_SCell_List = 198

    latest_RRC_Version_Enhanced = 199

    Associated_SCell_Item = 200

    Cell_Direction = 201

    SRBs_Setup_List = 202

    SRBs_Setup_Item = 203

    SRBs_SetupMod_List = 204

    SRBs_SetupMod_Item = 205

    SRBs_Modified_List = 206

    SRBs_Modified_Item = 207

    Ph_InfoSCG = 208

    RequestedBandCombinationIndex = 209

    RequestedFeatureSetEntryIndex = 210

    RequestedP_MaxFR2 = 211

    DRX_Config = 212

    IgnoreResourceCoordinationContainer = 213

    UEAssistanceInformation = 214

    NeedforGap = 215

    PagingOrigin = 216

    new_gNB_CU_UE_F1AP_ID = 217

    RedirectedRRCmessage = 218

    new_gNB_DU_UE_F1AP_ID = 219

    NotificationInformation = 220

    PLMNAssistanceInfoForNetShar = 221

    UEContextNotRetrievable = 222

    BPLMN_ID_Info_List = 223

    SelectedPLMNID = 224

    UAC_Assistance_Info = 225

    RANUEID = 226

    GNB_DU_TNL_Association_To_Remove_Item = 227

    GNB_DU_TNL_Association_To_Remove_List = 228

    TNLAssociationTransportLayerAddressgNBDU = 229

    portNumber = 230

    AdditionalSIBMessageList = 231

    Cell_Type = 232

    IgnorePRACHConfiguration = 233

    CG_Config = 234

    PDCCH_BlindDetectionSCG = 235

    Requested_PDCCH_BlindDetectionSCG = 236

    Ph_InfoMCG = 237

    MeasGapSharingConfig = 238

    systemInformationAreaID = 239

    areaScope = 240

    RRCContainer_RRCSetupComplete = 241

    TraceActivation = 242

    TraceID = 243

    Neighbour_Cell_Information_List = 244

    ProtocolIE_ID_246_not_to_be_used = 246

    ProtocolIE_ID_247_not_to_be_used = 247

    AdditionalRRMPriorityIndex = 248

    DUCURadioInformationType = 249

    CUDURadioInformationType = 250

    AggressorgNBSetID = 251

    VictimgNBSetID = 252

    LowerLayerPresenceStatusChange = 253

    Transport_Layer_Address_Info = 254

    Neighbour_Cell_Information_Item = 255

    IntendedTDD_DL_ULConfig = 256

    QosMonitoringRequest = 257

    BHChannels_ToBeSetup_List = 258

    BHChannels_ToBeSetup_Item = 259

    BHChannels_Setup_List = 260

    BHChannels_Setup_Item = 261

    BHChannels_ToBeModified_Item = 262

    BHChannels_ToBeModified_List = 263

    BHChannels_ToBeReleased_Item = 264

    BHChannels_ToBeReleased_List = 265

    BHChannels_ToBeSetupMod_Item = 266

    BHChannels_ToBeSetupMod_List = 267

    BHChannels_FailedToBeModified_Item = 268

    BHChannels_FailedToBeModified_List = 269

    BHChannels_FailedToBeSetupMod_Item = 270

    BHChannels_FailedToBeSetupMod_List = 271

    BHChannels_Modified_Item = 272

    BHChannels_Modified_List = 273

    BHChannels_SetupMod_Item = 274

    BHChannels_SetupMod_List = 275

    BHChannels_Required_ToBeReleased_Item = 276

    BHChannels_Required_ToBeReleased_List = 277

    BHChannels_FailedToBeSetup_Item = 278

    BHChannels_FailedToBeSetup_List = 279

    BHInfo = 280

    BAPAddress = 281

    ConfiguredBAPAddress = 282

    BH_Routing_Information_Added_List = 283

    BH_Routing_Information_Added_List_Item = 284

    BH_Routing_Information_Removed_List = 285

    BH_Routing_Information_Removed_List_Item = 286

    UL_BH_Non_UP_Traffic_Mapping = 287

    Activated_Cells_to_be_Updated_List = 288

    Child_Nodes_List = 289

    IAB_Info_IAB_DU = 290

    IAB_Info_IAB_donor_CU = 291

    IAB_TNL_Addresses_To_Remove_List = 292

    IAB_TNL_Addresses_To_Remove_Item = 293

    IAB_Allocated_TNL_Address_List = 294

    IAB_Allocated_TNL_Address_Item = 295

    IABIPv6RequestType = 296

    IABv4AddressesRequested = 297

    IAB_Barred = 298

    TrafficMappingInformation = 299

    UL_UP_TNL_Information_to_Update_List = 300

    UL_UP_TNL_Information_to_Update_List_Item = 301

    UL_UP_TNL_Address_to_Update_List = 302

    UL_UP_TNL_Address_to_Update_List_Item = 303

    DL_UP_TNL_Address_to_Update_List = 304

    DL_UP_TNL_Address_to_Update_List_Item = 305

    NRV2XServicesAuthorized = 306

    LTEV2XServicesAuthorized = 307

    NRUESidelinkAggregateMaximumBitrate = 308

    LTEUESidelinkAggregateMaximumBitrate = 309

    SIB12_message = 310

    SIB13_message = 311

    SIB14_message = 312

    SLDRBs_FailedToBeModified_Item = 313

    SLDRBs_FailedToBeModified_List = 314

    SLDRBs_FailedToBeSetup_Item = 315

    SLDRBs_FailedToBeSetup_List = 316

    SLDRBs_Modified_Item = 317

    SLDRBs_Modified_List = 318

    SLDRBs_Required_ToBeModified_Item = 319

    SLDRBs_Required_ToBeModified_List = 320

    SLDRBs_Required_ToBeReleased_Item = 321

    SLDRBs_Required_ToBeReleased_List = 322

    SLDRBs_Setup_Item = 323

    SLDRBs_Setup_List = 324

    SLDRBs_ToBeModified_Item = 325

    SLDRBs_ToBeModified_List = 326

    SLDRBs_ToBeReleased_Item = 327

    SLDRBs_ToBeReleased_List = 328

    SLDRBs_ToBeSetup_Item = 329

    SLDRBs_ToBeSetup_List = 330

    SLDRBs_ToBeSetupMod_Item = 331

    SLDRBs_ToBeSetupMod_List = 332

    SLDRBs_SetupMod_List = 333

    SLDRBs_FailedToBeSetupMod_List = 334

    SLDRBs_SetupMod_Item = 335

    SLDRBs_FailedToBeSetupMod_Item = 336

    SLDRBs_ModifiedConf_List = 337

    SLDRBs_ModifiedConf_Item = 338

    UEAssistanceInformationEUTRA = 339

    PC5LinkAMBR = 340

    SL_PHY_MAC_RLC_Config = 341

    SL_ConfigDedicatedEUTRA_Info = 342

    AlternativeQoSParaSetList = 343

    CurrentQoSParaSetIndex = 344

    gNBCUMeasurementID = 345

    gNBDUMeasurementID = 346

    RegistrationRequest = 347

    ReportCharacteristics = 348

    CellToReportList = 349

    CellMeasurementResultList = 350

    HardwareLoadIndicator = 351

    ReportingPeriodicity = 352

    TNLCapacityIndicator = 353

    CarrierList = 354

    ULCarrierList = 355

    FrequencyShift7p5khz = 356

    SSB_PositionsInBurst = 357

    NRPRACHConfig = 358

    RAReportList = 359

    RLFReportInformationList = 360

    TDD_UL_DLConfigCommonNR = 361

    CNPacketDelayBudgetDownlink = 362

    ExtendedPacketDelayBudget = 363

    TSCTrafficCharacteristics = 364

    ReportingRequestType = 365

    TimeReferenceInformation = 366

    CNPacketDelayBudgetUplink = 369

    AdditionalPDCPDuplicationTNL_List = 370

    RLCDuplicationInformation = 371

    AdditionalDuplicationIndication = 372

    ConditionalInterDUMobilityInformation = 373

    ConditionalIntraDUMobilityInformation = 374

    targetCellsToCancel = 375

    requestedTargetCellGlobalID = 376

    ManagementBasedMDTPLMNList = 377

    TraceCollectionEntityIPAddress = 378

    PrivacyIndicator = 379

    TraceCollectionEntityURI = 380

    mdtConfiguration = 381

    ServingNID = 382

    NPNBroadcastInformation = 383

    NPNSupportInfo = 384

    NID = 385

    AvailableSNPN_ID_List = 386

    SIB10_message = 387

    DLCarrierList = 389

    ExtendedTAISliceSupportList = 390

    RequestedSRSTransmissionCharacteristics = 391

    PosAssistance_Information = 392

    PosBroadcast = 393

    RoutingID = 394

    PosAssistanceInformationFailureList = 395

    PosMeasurementQuantities = 396

    PosMeasurementResultList = 397

    TRPInformationTypeListTRPReq = 398

    TRPInformationTypeItem = 399

    TRPInformationListTRPResp = 400

    TRPInformationItem = 401

    LMF_MeasurementID = 402

    SRSType = 403

    ActivationTime = 404

    AbortTransmission = 405

    PositioningBroadcastCells = 406

    SRSConfiguration = 407

    PosReportCharacteristics = 408

    PosMeasurementPeriodicity = 409

    TRPList = 410

    RAN_MeasurementID = 411

    LMF_UE_MeasurementID = 412

    RAN_UE_MeasurementID = 413

    E_CID_MeasurementQuantities = 414

    E_CID_MeasurementQuantities_Item = 415

    E_CID_MeasurementPeriodicity = 416

    E_CID_MeasurementResult = 417

    Cell_Portion_ID = 418

    SFNInitialisationTime = 419

    SystemFrameNumber = 420

    SlotNumber = 421

    TRP_MeasurementRequestList = 422

    MeasurementBeamInfoRequest = 423

    E_CID_ReportCharacteristics = 424

    ConfiguredTACIndication = 425

    Extended_GNB_CU_Name = 426

    Extended_GNB_DU_Name = 427

    F1CTransferPath = 428

    SFN_Offset = 429

    TransmissionStopIndicator = 430

    SrsFrequency = 431

    SCGIndicator = 432

    EstimatedArrivalProbability = 433

    TRPType = 434

    SRSSpatialRelationPerSRSResource = 435

    PDCPTerminatingNodeDLTNLAddrInfo = 436

    ENBDLTNLAddress = 437

    PosMeasurementPeriodicityExtended = 438

    PRS_Resource_ID = 439

    LocationMeasurementInformation = 440

    SliceRadioResourceStatus = 441

    CompositeAvailableCapacity_SUL = 442

    SuccessfulHOReportInformationList = 443

    NR_U_Channel_List = 444

    NR_U = 445

    Coverage_Modification_Notification = 446

    CCO_Assistance_Information = 447

    ProtocolIE_ID_448_not_to_be_used = 448

    CellsForSON_List = 449

    MIMOPRBusageInformation = 450

    gNB_CU_MBS_F1AP_ID = 451

    gNB_DU_MBS_F1AP_ID = 452

    ProtocolIE_ID_453_not_to_be_used = 453

    MBS_CUtoDURRCInformation = 454

    MBS_Session_ID = 455

    SNSSAI = 456

    MBS_Broadcast_NeighbourCellList = 457

    BroadcastMRBs_FailedToBeModified_List = 458

    BroadcastMRBs_FailedToBeModified_Item = 459

    BroadcastMRBs_FailedToBeSetup_List = 460

    BroadcastMRBs_FailedToBeSetup_Item = 461

    BroadcastMRBs_FailedToBeSetupMod_List = 462

    BroadcastMRBs_FailedToBeSetupMod_Item = 463

    BroadcastMRBs_Modified_List = 464

    BroadcastMRBs_Modified_Item = 465

    BroadcastMRBs_Setup_List = 466

    BroadcastMRBs_Setup_Item = 467

    BroadcastMRBs_SetupMod_List = 468

    BroadcastMRBs_SetupMod_Item = 469

    BroadcastMRBs_ToBeModified_List = 470

    BroadcastMRBs_ToBeModified_Item = 471

    BroadcastMRBs_ToBeReleased_List = 472

    BroadcastMRBs_ToBeReleased_Item = 473

    BroadcastMRBs_ToBeSetup_List = 474

    BroadcastMRBs_ToBeSetup_Item = 475

    BroadcastMRBs_ToBeSetupMod_List = 476

    BroadcastMRBs_ToBeSetupMod_Item = 477

    Supported_MBS_FSA_ID_List = 478

    UEIdentity_List_For_Paging_List = 479

    UEIdentity_List_For_Paging_Item = 480

    MBS_ServiceArea = 481

    MulticastMRBs_FailedToBeModified_List = 482

    MulticastMRBs_FailedToBeModified_Item = 483

    MulticastMRBs_FailedToBeSetup_List = 484

    MulticastMRBs_FailedToBeSetup_Item = 485

    MulticastMRBs_FailedToBeSetupMod_List = 486

    MulticastMRBs_FailedToBeSetupMod_Item = 487

    MulticastMRBs_Modified_List = 488

    MulticastMRBs_Modified_Item = 489

    MulticastMRBs_Setup_List = 490

    MulticastMRBs_Setup_Item = 491

    MulticastMRBs_SetupMod_List = 492

    MulticastMRBs_SetupMod_Item = 493

    MulticastMRBs_ToBeModified_List = 494

    MulticastMRBs_ToBeModified_Item = 495

    MulticastMRBs_ToBeReleased_List = 496

    MulticastMRBs_ToBeReleased_Item = 497

    MulticastMRBs_ToBeSetup_List = 498

    MulticastMRBs_ToBeSetup_Item = 499

    MulticastMRBs_ToBeSetupMod_List = 500

    MulticastMRBs_ToBeSetupMod_Item = 501

    MBSMulticastF1UContextDescriptor = 502

    MulticastF1UContext_ToBeSetup_List = 503

    MulticastF1UContext_ToBeSetup_Item = 504

    MulticastF1UContext_Setup_List = 505

    MulticastF1UContext_Setup_Item = 506

    MulticastF1UContext_FailedToBeSetup_List = 507

    MulticastF1UContext_FailedToBeSetup_Item = 508

    IABCongestionIndication = 509

    IABConditionalRRCMessageDeliveryIndication = 510

    F1CTransferPathNRDC = 511

    BufferSizeThresh = 512

    IAB_TNL_Addresses_Exception = 513

    BAP_Header_Rewriting_Added_List = 514

    BAP_Header_Rewriting_Added_List_Item = 515

    Re_routingEnableIndicator = 516

    NonF1terminatingTopologyIndicator = 517

    EgressNonF1terminatingTopologyIndicator = 518

    IngressNonF1terminatingTopologyIndicator = 519

    rBSetConfiguration = 520

    frequency_Domain_HSNA_Configuration_List = 521

    child_IAB_Nodes_NA_Resource_List = 522

    Parent_IAB_Nodes_NA_Resource_Configuration_List = 523

    uL_FreqInfo = 524

    uL_Transmission_Bandwidth = 525

    dL_FreqInfo = 526

    dL_Transmission_Bandwidth = 527

    uL_NR_Carrier_List = 528

    dL_NR_Carrier_List = 529

    nRFreqInfo = 530

    transmission_Bandwidth = 531

    nR_Carrier_List = 532

    Neighbour_Node_Cells_List = 533

    Serving_Cells_List = 534

    permutation = 535

    MDTPollutedMeasurementIndicator = 536

    M5ReportAmount = 537

    M6ReportAmount = 538

    M7ReportAmount = 539

    SurvivalTime = 540

    PDCMeasurementPeriodicity = 541

    PDCMeasurementQuantities = 542

    PDCMeasurementQuantities_Item = 543

    PDCMeasurementResult = 544

    PDCReportType = 545

    RAN_UE_PDC_MeasID = 546

    SCGActivationRequest = 547

    SCGActivationStatus = 548

    PRSTRPList = 549

    PRSTransmissionTRPList = 550

    OnDemandPRS = 551

    AoA_SearchWindow = 552

    TRP_MeasurementUpdateList = 553

    ZoAInformation = 554

    ResponseTime = 555

    ARPLocationInfo = 556

    ARP_ID = 557

    MultipleULAoA = 558

    UL_SRS_RSRPP = 559

    SRSResourcetype = 560

    ExtendedAdditionalPathList = 561

    LoS_NLoSInformation = 562

    NumberOfTRPRxTEG = 564

    NumberOfTRPRxTxTEG = 565

    TRPTxTEGAssociation = 566

    TRPTEGInformation = 567

    TRPRx_TEGInformation = 568

    TRP_PRS_Info_List = 569

    PRS_Measurement_Info_List = 570

    PRSConfigRequestType = 571

    MeasurementTimeOccasion = 573

    MeasurementCharacteristicsRequestIndicator = 574

    UEReportingInformation = 575

    PosContextRevIndication = 576

    TRPBeamAntennaInformation = 577

    NRRedCapUEIndication = 578

    Redcap_Bcast_Information = 579

    RANUEPagingDRX = 580

    CNUEPagingDRX = 581

    NRPagingeDRXInformation = 582

    NRPagingeDRXInformationforRRCINACTIVE = 583

    NR_TADV = 584

    QoEInformation = 585

    CG_SDTQueryIndication = 586

    SDT_MAC_PHY_CG_Config = 587

    CG_SDTKeptIndicator = 588

    CG_SDTindicatorSetup = 589

    CG_SDTindicatorMod = 590

    CG_SDTSessionInfoOld = 591

    SDTInformation = 592

    SDTRLCBearerConfiguration = 593

    FiveG_ProSeAuthorized = 594

    FiveG_ProSeUEPC5AggregateMaximumBitrate = 595

    FiveG_ProSePC5LinkAMBR = 596

    SRBMappingInfo = 597

    DRBMappingInfo = 598

    UuRLCChannelToBeSetupList = 599

    UuRLCChannelToBeModifiedList = 600

    UuRLCChannelToBeReleasedList = 601

    UuRLCChannelSetupList = 602

    UuRLCChannelFailedToBeSetupList = 603

    UuRLCChannelModifiedList = 604

    UuRLCChannelFailedToBeModifiedList = 605

    UuRLCChannelRequiredToBeModifiedList = 606

    UuRLCChannelRequiredToBeReleasedList = 607

    PC5RLCChannelToBeSetupList = 608

    PC5RLCChannelToBeModifiedList = 609

    PC5RLCChannelToBeReleasedList = 610

    PC5RLCChannelSetupList = 611

    PC5RLCChannelFailedToBeSetupList = 612

    PC5RLCChannelFailedToBeModifiedList = 613

    PC5RLCChannelRequiredToBeModifiedList = 614

    PC5RLCChannelRequiredToBeReleasedList = 615

    PC5RLCChannelModifiedList = 616

    SidelinkRelayConfiguration = 617

    UpdatedRemoteUELocalID = 618

    PathSwitchConfiguration = 619

    PagingCause = 620

    MUSIM_GapConfig = 621

    PEIPSAssistanceInfo = 622

    UEPagingCapability = 623

    LastUsedCellIndication = 624

    SIB17_message = 625

    GNBDUUESliceMaximumBitRateList = 626

    SIB20_message = 627

    UE_MulticastMRBs_ToBeReleased_List = 628

    UE_MulticastMRBs_ToBeReleased_Item = 629

    UE_MulticastMRBs_ToBeSetup_List = 630

    UE_MulticastMRBs_ToBeSetup_Item = 631

    MulticastMBSSessionSetupList = 632

    MulticastMBSSessionRemoveList = 633

    PosMeasurementAmount = 634

    SDT_Termination_Request = 635

    pathPower = 636

    DU_RX_MT_RX_Extend = 637

    DU_TX_MT_TX_Extend = 638

    DU_RX_MT_TX_Extend = 639

    DU_TX_MT_RX_Extend = 640

    BAP_Header_Rewriting_Removed_List = 641

    BAP_Header_Rewriting_Removed_List_Item = 642

    SLDRXCycleList = 643

    TAINSAGSupportList = 644

    SL_RLC_ChannelToAddModList = 645

    BroadcastAreaScope = 646

    ManagementBasedMDTPLMNModificationList = 647

    SIB15_message = 648

    ActivationRequestType = 649

    PosMeasGapPreConfigList = 650

    InterFrequencyConfig_NoGap = 651

    MBSInterestIndication = 652

    UE_MulticastMRBs_ConfirmedToBeModified_List = 653

    UE_MulticastMRBs_ConfirmedToBeModified_Item = 654

    UE_MulticastMRBs_RequiredToBeModified_List = 655

    UE_MulticastMRBs_RequiredToBeModified_Item = 656

    UE_MulticastMRBs_RequiredToBeReleased_List = 657

    UE_MulticastMRBs_RequiredToBeReleased_Item = 658

    L571Info = 659

    L1151Info = 660

    SCS_480 = 661

    SCS_960 = 662

    SRSPortIndex = 663

    PEISubgroupingSupportIndication = 664

    NeedForGapsInfoNR = 665

    NeedForGapNCSGInfoNR = 666

    NeedForGapNCSGInfoEUTRA = 667

    ProtocolIE_ID_668_not_to_be_used = 668

    ProtocolIE_ID_669_not_to_be_used = 669

    ProtocolIE_ID_670_not_to_be_used = 670

    Source_MRB_ID = 671

    PosMeasurementPeriodicityNR_AoA = 672

    RedCapIndication = 673

    SRSPosRRCInactiveConfig = 674

    SDTBearerConfigurationQueryIndication = 675

    SDTBearerConfigurationInfo = 676

    UL_GapFR2_Config = 677

    ConfigRestrictInfoDAPS = 678

    UE_MulticastMRBs_Setup_List = 679

    UE_MulticastMRBs_Setup_Item = 680

    MulticastF1UContextReferenceCU = 681

    PosSItypeList = 682

    DAPS_HO_Status = 683

    UplinkTxDirectCurrentTwoCarrierListInfo = 684

    UE_MulticastMRBs_ToBeSetup_atModify_List = 685

    UE_MulticastMRBs_ToBeSetup_atModify_Item = 686

    MC_PagingCell_List = 687

    MC_PagingCell_Item = 688

    SRSPosRRCInactiveQueryIndication = 689

    UlTxDirectCurrentMoreCarrierInformation = 690

    CPACMCGInformation = 691

    TwoPHRModeMCG = 692

    TwoPHRModeSCG = 693

    ExtendedUEIdentityIndexValue = 694

    ServingCellMO_List = 695

    ServingCellMO_List_Item = 696

    ServingCellMO_encoded_in_CGC_List = 697

    HashedUEIdentityIndexValue = 698

    UE_MulticastMRBs_Setupnew_List = 699

    UE_MulticastMRBs_Setupnew_Item = 700

    ncd_SSB_RedCapInitialBWP_SDT = 701

    nrofSymbolsExtended = 702

    repetitionFactorExtended = 703

    startRBHopping = 704

    startRBIndex = 705

    transmissionCombn8 = 706

    ServCellInfoList = 707

    DedicatedSIDeliveryIndication = 708

    Configured_BWP_List = 709

    Preconfigured_measurement_GAP_Request = 710

    BWP_Id = 711

    NetworkControlledRepeaterAuthorized = 712

    MT_SDT_Information = 713

    ExtendedResourceSymbolOffset = 714

    NeedForInterruptionInfoNR = 715

    SDT_Volume_Threshold = 716

    SupportedUETypeList = 717

    MusimCapabilityRestrictionIndication = 718

    duplicationIndication = 719

    LTMInformation_Setup = 720

    LTMConfigurationIDMappingList = 721

    LTMInformation_Modify = 722

    LTMCells_ToBeReleased_List = 723

    ProtocolIE_ID_724_not_to_be_used = 724

    LTMConfiguration = 725

    EarlySyncInformation_Request = 726

    EarlySyncInformation = 727

    EarlySyncCandidateCellInformation_List = 728

    LTMCellSwitchInformation = 729

    DUtoCUTAInformation_List = 730

    ProtocolIE_ID_731_not_to_be_used = 731

    dRB_List = 732

    DeactivationIndication = 733

    RAReportIndicationList = 734

    ChannelOccupancyTimePercentageUL = 735

    SuccessfulPSCellChangeReportInformationList = 736

    RadioResourceStatusNR_U = 737

    FiveG_ProSeLayer2Multipath = 738

    FiveG_ProSeLayer2UEtoUERelay = 739

    FiveG_ProSeLayer2UEtoUERemote = 740

    PathAdditionInformation = 741

    Recommended_SSBs_List = 742

    Recommended_SSBs_for_Paging_List = 743

    SSBs_withinTheCell_tobe_Activated_List = 744

    Cells_With_SSBs_Activated_List = 745

    Cells_Allowed_to_be_Deactivated_List = 746

    Cells_Allowed_to_be_Deactivated_List_Item = 747

    Coverage_Modification_Cause = 748

    RANTSSRequestType = 749

    RANTimingSynchronisationStatusInfo = 750

    TSCTrafficCharacteristicsFeedback = 751

    RANfeedbacktype = 752

    Mobile_TRP_LocationInformation = 753

    Mobile_IAB_MT_UE_ID = 754

    Target_gNB_ID = 755

    Target_gNB_IP_address = 756

    Target_SeGW_IP_address = 757

    Activated_Cells_Mapping_List = 758

    Activated_Cells_Mapping_List_Item = 759

    F1SetupOutcome = 760

    RRC_Terminating_IAB_Donor_Related_Info = 761

    RRC_Terminating_IAB_Donor_gNB_ID = 762

    NCGI_to_be_Updated_List = 763

    NCGI_to_be_Updated_List_Item = 764

    Mobile_IAB_MTUserLocationInformation = 765

    MobileAccessPointLocation = 766

    AssociatedSessionID = 767

    IndicationMCInactiveReception = 768

    MulticastCU2DURRCInfo = 769

    MBSMulticastSessionReceptionState = 770

    F1UTunnelNotEstablished = 771

    MulticastDU2CURRCInfo = 772

    SIB24_message = 773

    MulticastCU2DUCommonRRCInfo = 774

    PDUSetQoSParameters = 775

    N6JitterInformation = 776

    ECNMarkingorCongestionInformationReportingRequest = 777

    ECNMarkingorCongestionInformationReportingStatus = 778

    NRA2XServicesAuthorized = 779

    LTEA2XServicesAuthorized = 780

    NRUESidelinkAggregateMaximumBitrateForA2X = 781

    LTEUESidelinkAggregateMaximumBitrateForA2X = 782

    NReRedCapUEIndication = 783

    ERedcap_Bcast_Information = 784

    NRPaginglongeDRXInformationforRRCINACTIVE = 785

    SCPAC_Request = 786

    Target_F1_Terminating_Donor_gNB_ID = 787

    MobileIAB_Barred = 788

    Broadcast_MRBs_Transport_Request_List = 789

    Broadcast_MRBs_Transport_Request_Item = 790

    S_CPACLowerLayerReferenceConfigRequest = 791

    S_CPAC_Configuration = 792

    MusimCandidateBandList = 793

    DLLBTFailureInformationRequest = 794

    DLLBTFailureInformationList = 795

    PSIbasedSDUdiscardUL = 796

    SIB22_message = 797

    CUtoDUTAInformation_List = 798

    U2URLCChannelQoS = 799

    SL_PHY_MAC_RLC_ConfigExt = 800

    SLPositioning_Ranging_Service_Info = 801

    TimeWindowInformation_SRS_List = 802

    TimeWindowInformation_Measurement_List = 803

    UL_RSCP = 804

    BW_Aggregation_Request_Indication = 805

    ReportingGranularitykminus1 = 806

    ReportingGranularitykminus2 = 807

    ReportingGranularitykminus1additionalpath = 808

    ReportingGranularitykminus2additionalpath = 809

    TimingReportingGranularityFactorExtended = 810

    SRSPosRRCInactiveValidityAreaConfig = 811

    PosValidityAreaCellList = 812

    SRSReservationType = 813

    SymbolIndex = 814

    PRSBWAggregationRequestInfoList = 815

    AggregatedPosSRSResourceIDList = 816

    AggregatedPRSResourceSetList = 817

    PhaseQuality = 818

    MeasuredFrequencyHops = 819

    TxHoppingConfiguration = 820

    ReportingGranularitykminus3 = 821

    ReportingGranularitykminus4 = 822

    ReportingGranularitykminus5 = 823

    ReportingGranularitykminus6 = 824

    ReportingGranularitykminus3additionalpath = 825

    ReportingGranularitykminus4additionalpath = 826

    ReportingGranularitykminus5additionalpath = 827

    ReportingGranularitykminus6additionalpath = 828

    AggregatedPosSRSResourceSetList = 829

    RequestedSRSPreconfigurationCharacteristics_List = 830

    SRSPreconfiguration_List = 831

    SRSInformation = 832

    ValidityAreaSpecificSRSInformation = 833

    E_CID_MeasuredResultsAssociatedInfoList = 834

    XR_Bcast_Information = 835

    MaxDataBurstVolume = 836

    TAInformation_List = 837

    NonIntegerDRXCycle = 838

    PointA = 839

    SCS_SpecificCarrier = 840

    NR_PCI = 841

    PeerUE_ID = 842

    EarlySyncServingCellInformation = 843

    RANSharingAssistanceInformation = 844

    LTMCFRAResourceConfig_List = 845

    F1U_PathFailure = 846

    MeasBasedOnAggregatedResources = 847

    SIB23_message = 848

    BarringExemptionforEmerCallInfo = 849

    SIB17bis_message = 850

    ReportingIntervalIMs = 851

    Transmission_Bandwidth_asymmetric = 852

    TagIDPointer = 853

    LocalOrigin = 854

    LTMResetInformation = 855

    SRSPosPeriodicConfigHyperSFNIndex = 856

    PreconfiguredSRSInformation = 857

    candidatePSCellsToCancel = 858

    MobilityInitiation = 859

    ValidityAreaSpecificSRSInformationExtended = 860

    PLMNIndexNRAssistanceInfoForNetShar = 861

    TCIStatesConfigurationsList = 862

    LTMTCIStatesConfigurationsList = 863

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
