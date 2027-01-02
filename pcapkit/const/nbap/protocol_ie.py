# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""NBAP protocol IE identifiers, 3GPP TS 25.433.
===================================================

.. module:: pcapkit.const.nbap.protocol_ie

This module contains the constant enumeration for **NBAP protocol IE identifiers, 3GPP TS 25.433.**,
which is automatically generated from :class:`pcapkit.vendor.nbap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] NBAP protocol IE identifiers, 3GPP TS 25.433."""

    AICH_Information = 0

    AICH_InformationItem_ResourceStatusInd = 1

    Local_Cell_Group_InformationItem_AuditRsp = 2

    Local_Cell_Group_InformationItem_ResourceStatusInd = 3

    Local_Cell_Group_InformationItem2_ResourceStatusInd = 4

    Local_Cell_Group_InformationList_AuditRsp = 5

    CFNReportingIndicator = 6

    BCH_Information = 7

    BCH_InformationItem_ResourceStatusInd = 8

    BCCH_ModificationTime = 9

    BlockingPriorityIndicator = 10

    SFNReportingIndicator = 11

    InnerLoopDLPCStatus = 12

    Cause = 13

    CCP_InformationItem_AuditRsp = 14

    CCP_InformationList_AuditRsp = 15

    CCP_InformationItem_ResourceStatusInd = 16

    Cell_InformationItem_AuditRsp = 17

    Cell_InformationItem_ResourceStatusInd = 18

    Cell_InformationList_AuditRsp = 19

    PRACH_ParametersItem_CTCH_SetupRqstTDD = 20

    DL_DPCH_TimingAdjustment = 21

    FPACH_LCR_InformationList_AuditRsp = 22

    CellParameterID = 23

    CFN = 24

    C_ID = 25

    Unused_ProtocolIE_ID_26 = 26

    Unused_ProtocolIE_ID_27 = 27

    DL_PowerBalancing_Information = 28

    DL_PowerBalancing_ActivationIndicator = 29

    DL_PowerBalancing_UpdatedIndicator = 30

    CommonMeasurementObjectType_CM_Rprt = 31

    CommonMeasurementObjectType_CM_Rqst = 32

    CommonMeasurementObjectType_CM_Rsp = 33

    CommonMeasurementType = 34

    CommonPhysicalChannelID = 35

    CommonPhysicalChannelType_CTCH_SetupRqstFDD = 36

    CommonPhysicalChannelType_CTCH_SetupRqstTDD = 37

    CommonMeasurementAccuracy = 39

    CommunicationControlPortID = 40

    IPDLParameter_Information_LCR_Cell_SetupRqstTDD = 41

    IPDLParameter_Information_LCR_Cell_ReconfRqstTDD = 42

    ConfigurationGenerationID = 43

    CRNC_CommunicationContextID = 44

    CriticalityDiagnostics = 45

    CCTrCH_InformationItem_RL_FailureInd = 46

    CCTrCH_InformationItem_RL_RestoreInd = 47

    DCHs_to_Add_FDD = 48

    DCH_AddList_RL_ReconfPrepTDD = 49

    DCHs_to_Add_TDD = 50

    RL_InformationResponse_LCR_RL_AdditionRspTDD = 51

    DCH_DeleteList_RL_ReconfPrepFDD = 52

    DCH_DeleteList_RL_ReconfPrepTDD = 53

    DCH_DeleteList_RL_ReconfRqstFDD = 54

    DCH_DeleteList_RL_ReconfRqstTDD = 55

    DCH_FDD_Information = 56

    DCH_TDD_Information = 57

    neighbouringTDDCellMeasurementInformationLCR = 58

    DCH_InformationResponse = 59

    FDD_DCHs_to_Modify = 62

    TDD_DCHs_to_Modify = 63

    Unused_ProtocolIE_ID_64 = 64

    DCH_ModifyList_RL_ReconfRqstTDD = 65

    PDSCH_RL_ID = 66

    DedicatedMeasurementObjectType_DM_Rprt = 67

    DedicatedMeasurementObjectType_DM_Rqst = 68

    DedicatedMeasurementObjectType_DM_Rsp = 69

    DedicatedMeasurementType = 70

    DL_CCTrCH_InformationItem_RL_SetupRqstTDD = 72

    DL_CCTrCH_InformationList_RL_AdditionRqstTDD = 73

    DL_DPCH_LCR_Information_RL_SetupRqstTDD = 74

    DL_CCTrCH_InformationList_RL_SetupRqstTDD = 76

    DL_DPCH_InformationItem_RL_AdditionRqstTDD = 77

    DwPCH_LCR_Information = 78

    DL_DPCH_InformationList_RL_SetupRqstTDD = 79

    DL_DPCH_Information_RL_ReconfPrepFDD = 81

    DL_DPCH_Information_RL_ReconfRqstFDD = 82

    DL_DPCH_Information_RL_SetupRqstFDD = 83

    DL_ReferencePowerInformationItem_DL_PC_Rqst = 84

    DLReferencePower = 85

    DLReferencePowerList_DL_PC_Rqst = 86

    Unused_ProtocolIE_ID_87 = 87

    Unused_ProtocolIE_ID_89 = 89

    DwPCH_LCR_InformationList_AuditRsp = 90

    Unused_ProtocolIE_ID_91 = 91

    Unused_ProtocolIE_ID_93 = 93

    Unused_ProtocolIE_ID_94 = 94

    DSCHs_to_Add_TDD = 96

    DwPCH_LCR_Information_Cell_SetupRqstTDD = 97

    DSCH_Information_DeleteList_RL_ReconfPrepTDD = 98

    DwPCH_LCR_Information_Cell_ReconfRqstTDD = 99

    DSCH_Information_ModifyList_RL_ReconfPrepTDD = 100

    DwPCH_LCR_Information_ResourceStatusInd = 101

    bindingID = 102

    RL_Specific_DCH_Info = 103

    transportlayeraddress = 104

    DSCH_InformationResponse = 105

    Unused_ProtocolIE_ID_106 = 106

    DSCH_TDD_Information = 107

    Unused_ProtocolIE_ID_108 = 108

    Unused_ProtocolIE_ID_110 = 110

    Unused_ProtocolIE_ID_111 = 111

    Unused_ProtocolIE_ID_112 = 112

    End_Of_Audit_Sequence_Indicator = 113

    Start_Of_Audit_Sequence_Indicator = 114

    MessageStructure = 115

    FACH_Information = 116

    FACH_InformationItem_ResourceStatusInd = 117

    LateEntranceCellSyncInfoItem_CellSyncReprtTDD = 119

    FACH_ParametersList_CTCH_ReconfRqstTDD = 120

    FACH_ParametersListIE_CTCH_SetupRqstFDD = 121

    FACH_ParametersListIE_CTCH_SetupRqstTDD = 122

    IndicationType_ResourceStatusInd = 123

    Local_Cell_ID = 124

    Local_Cell_InformationItem_AuditRsp = 125

    Local_Cell_InformationItem_ResourceStatusInd = 126

    Local_Cell_InformationItem2_ResourceStatusInd = 127

    Local_Cell_InformationList_AuditRsp = 128

    AdjustmentPeriod = 129

    MaxAdjustmentStep = 130

    MaximumTransmissionPower = 131

    MeasurementFilterCoefficient = 132

    MeasurementID = 133

    MIB_SB_SIB_InformationList_SystemInfoUpdateRqst = 134

    DCH_RearrangeList_Bearer_RearrangeInd = 135

    DSCH_RearrangeList_Bearer_RearrangeInd = 136

    SignallingBearerRequestIndicator = 138

    TargetCommunicationControlPortID = 139

    USCH_RearrangeList_Bearer_RearrangeInd = 141

    Unused_ProtocolIE_ID_142 = 142

    NodeB_CommunicationContextID = 143

    P_CCPCH_Information = 144

    P_CCPCH_InformationItem_ResourceStatusInd = 145

    P_CPICH_Information = 146

    P_CPICH_InformationItem_ResourceStatusInd = 147

    P_SCH_Information = 148

    PCCPCH_Information_Cell_ReconfRqstTDD = 150

    PCCPCH_Information_Cell_SetupRqstTDD = 151

    maxFACH_Power_LCR_CTCH_SetupRqstTDD = 154

    PCH_Parameters_CTCH_ReconfRqstTDD = 155

    PCH_ParametersItem_CTCH_SetupRqstFDD = 156

    PCH_ParametersItem_CTCH_SetupRqstTDD = 157

    PCH_Information = 158

    PDSCH_Information_AddListIE_PSCH_ReconfRqst = 161

    PDSCH_Information_ModifyListIE_PSCH_ReconfRqst = 162

    PDSCHSets_AddList_PSCH_ReconfRqst = 163

    PDSCHSets_DeleteList_PSCH_ReconfRqst = 164

    PDSCHSets_ModifyList_PSCH_ReconfRqst = 165

    PICH_Information = 166

    PICH_ParametersItem_CTCH_SetupRqstTDD = 167

    PICH_Parameters_CTCH_ReconfRqstTDD = 168

    PowerAdjustmentType = 169

    PRACH_Information = 170

    maxFACH_Power_LCR_CTCH_ReconfRqstTDD = 174

    PrimaryCCPCH_Information_Cell_ReconfRqstFDD = 175

    PrimaryCCPCH_Information_Cell_SetupRqstFDD = 176

    PrimaryCPICH_Information_Cell_ReconfRqstFDD = 177

    PrimaryCPICH_Information_Cell_SetupRqstFDD = 178

    PrimarySCH_Information_Cell_ReconfRqstFDD = 179

    PrimarySCH_Information_Cell_SetupRqstFDD = 180

    PrimaryScramblingCode = 181

    SCH_Information_Cell_ReconfRqstTDD = 183

    SCH_Information_Cell_SetupRqstTDD = 184

    PUSCH_Information_AddListIE_PSCH_ReconfRqst = 185

    PUSCH_Information_ModifyListIE_PSCH_ReconfRqst = 186

    PUSCHSets_AddList_PSCH_ReconfRqst = 187

    PUSCHSets_DeleteList_PSCH_ReconfRqst = 188

    PUSCHSets_ModifyList_PSCH_ReconfRqst = 189

    RACH_Information = 190

    RACH_ParametersItem_CTCH_SetupRqstFDD = 196

    RACH_ParameterItem_CTCH_SetupRqstTDD = 197

    ReportCharacteristics = 198

    Reporting_Object_RL_FailureInd = 199

    Reporting_Object_RL_RestoreInd = 200

    RL_InformationItem_DM_Rprt = 202

    RL_InformationItem_DM_Rqst = 203

    RL_InformationItem_DM_Rsp = 204

    RL_InformationItem_RL_AdditionRqstFDD = 205

    RL_informationItem_RL_DeletionRqst = 206

    RL_InformationItem_RL_FailureInd = 207

    RL_InformationItem_RL_ReconfPrepFDD = 208

    RL_InformationItem_RL_ReconfRqstFDD = 209

    RL_InformationItem_RL_RestoreInd = 210

    RL_InformationItem_RL_SetupRqstFDD = 211

    RL_InformationList_RL_AdditionRqstFDD = 212

    RL_informationList_RL_DeletionRqst = 213

    RL_InformationList_RL_ReconfPrepFDD = 214

    RL_InformationList_RL_ReconfRqstFDD = 215

    RL_InformationList_RL_SetupRqstFDD = 216

    RL_InformationResponseItem_RL_AdditionRspFDD = 217

    RL_InformationResponseItem_RL_ReconfReady = 218

    RL_InformationResponseItem_RL_ReconfRsp = 219

    RL_InformationResponseItem_RL_SetupRspFDD = 220

    RL_InformationResponseList_RL_AdditionRspFDD = 221

    RL_InformationResponseList_RL_ReconfReady = 222

    RL_InformationResponseList_RL_ReconfRsp = 223

    RL_InformationResponseList_RL_SetupRspFDD = 224

    RL_InformationResponse_RL_AdditionRspTDD = 225

    RL_InformationResponse_RL_SetupRspTDD = 226

    RL_Information_RL_AdditionRqstTDD = 227

    RL_Information_RL_ReconfRqstTDD = 228

    RL_Information_RL_ReconfPrepTDD = 229

    RL_Information_RL_SetupRqstTDD = 230

    DelayedActivation = 231

    DelayedActivationList_RL_ActivationCmdFDD = 232

    DelayedActivationInformation_RL_ActivationCmdFDD = 233

    DelayedActivationList_RL_ActivationCmdTDD = 234

    DelayedActivationInformation_RL_ActivationCmdTDD = 235

    RL_ReconfigurationFailureItem_RL_ReconfFailure = 236

    RL_InformationList_RL_PreemptRequiredInd = 237

    RL_Set_InformationItem_DM_Rprt = 238

    RL_Set_InformationItem_DM_Rsp = 240

    RL_Set_InformationItem_RL_FailureInd = 241

    RL_Set_InformationItem_RL_RestoreInd = 242

    S_CCPCH_Information = 247

    S_CPICH_Information = 249

    SCH_Information = 251

    S_SCH_Information = 253

    Secondary_CCPCHListIE_CTCH_ReconfRqstTDD = 257

    Secondary_CCPCH_parameterListIE_CTCH_SetupRqstTDD = 258

    Secondary_CCPCH_Parameters_CTCH_ReconfRqstTDD = 259

    SecondaryCPICH_InformationItem_Cell_ReconfRqstFDD = 260

    SecondaryCPICH_InformationItem_Cell_SetupRqstFDD = 261

    SecondaryCPICH_InformationList_Cell_ReconfRqstFDD = 262

    SecondaryCPICH_InformationList_Cell_SetupRqstFDD = 263

    SecondarySCH_Information_Cell_ReconfRqstFDD = 264

    SecondarySCH_Information_Cell_SetupRqstFDD = 265

    SegmentInformationListIE_SystemInfoUpdate = 266

    SFN = 268

    ShutdownTimer = 269

    Successful_RL_InformationRespItem_RL_AdditionFailureFDD = 270

    Successful_RL_InformationRespItem_RL_SetupFailureFDD = 271

    SyncCase = 274

    SyncCaseIndicatorItem_Cell_SetupRqstTDD_PSCH = 275

    T_Cell = 276

    TimeSlotConfigurationList_Cell_ReconfRqstTDD = 277

    TimeSlotConfigurationList_Cell_SetupRqstTDD = 278

    TransmissionDiversityApplied = 279

    UARFCNforNt = 280

    UARFCNforNd = 281

    UARFCNforNu = 282

    TimeslotISCPInfo = 283

    UL_CCTrCH_InformationItem_RL_SetupRqstTDD = 284

    UL_CCTrCH_InformationList_RL_AdditionRqstTDD = 285

    RL_InformationItem_RL_PreemptRequiredInd = 286

    TimingAdvanceApplied = 287

    UL_CCTrCH_InformationList_RL_SetupRqstTDD = 288

    UL_DPCH_InformationItem_RL_AdditionRqstTDD = 289

    FPACH_LCR_Information = 290

    UL_DPCH_InformationList_RL_SetupRqstTDD = 291

    FPACH_LCR_Information_AuditRsp = 292

    UL_DPCH_Information_RL_ReconfPrepFDD = 293

    UL_DPCH_Information_RL_ReconfRqstFDD = 294

    UL_DPCH_Information_RL_SetupRqstFDD = 295

    Unsuccessful_RL_InformationRespItem_RL_AdditionFailureFDD = 296

    Unsuccessful_RL_InformationRespItem_RL_SetupFailureFDD = 297

    Unsuccessful_RL_InformationResp_RL_AdditionFailureTDD = 300

    Unsuccessful_RL_InformationResp_RL_SetupFailureTDD = 301

    USCH_Information_Add = 302

    USCH_Information_DeleteList_RL_ReconfPrepTDD = 304

    USCH_Information_ModifyList_RL_ReconfPrepTDD = 306

    USCH_InformationResponse = 309

    USCH_Information = 310

    FPACH_LCR_InformationList_ResourceStatusInd = 311

    FPACH_LCR_Parameters_CTCH_SetupRqstTDD = 312

    FPACH_LCR_Parameters_CTCH_ReconfRqstTDD = 314

    Active_Pattern_Sequence_Information = 315

    AICH_ParametersListIE_CTCH_ReconfRqstFDD = 316

    AdjustmentRatio = 317

    Not_Used_320 = 320

    Not_Used_322 = 322

    FACH_ParametersListIE_CTCH_ReconfRqstFDD = 323

    CauseLevel_PSCH_ReconfFailure = 324

    CauseLevel_RL_AdditionFailureFDD = 325

    CauseLevel_RL_AdditionFailureTDD = 326

    CauseLevel_RL_ReconfFailure = 327

    CauseLevel_RL_SetupFailureFDD = 328

    CauseLevel_RL_SetupFailureTDD = 329

    Not_Used_330 = 330

    Not_Used_332 = 332

    Closed_Loop_Timing_Adjustment_Mode = 333

    CommonPhysicalChannelType_CTCH_ReconfRqstFDD = 334

    Compressed_Mode_Deactivation_Flag = 335

    Not_Used_336 = 336

    Not_Used_342 = 342

    Not_Used_343 = 343

    DL_CCTrCH_InformationAddList_RL_ReconfPrepTDD = 346

    DL_CCTrCH_InformationDeleteItem_RL_ReconfRqstTDD = 347

    DL_CCTrCH_InformationDeleteList_RL_ReconfPrepTDD = 348

    DL_CCTrCH_InformationDeleteList_RL_ReconfRqstTDD = 349

    DL_CCTrCH_InformationModifyItem_RL_ReconfRqstTDD = 350

    DL_CCTrCH_InformationModifyList_RL_ReconfPrepTDD = 351

    DL_CCTrCH_InformationModifyList_RL_ReconfRqstTDD = 352

    DL_DPCH_InformationAddListIE_RL_ReconfPrepTDD = 353

    DL_DPCH_InformationModify_AddListIE_RL_ReconfPrepTDD = 355

    DL_DPCH_InformationModify_DeleteListIE_RL_ReconfPrepTDD = 356

    DL_DPCH_InformationModify_ModifyListIE_RL_ReconfPrepTDD = 357

    DL_TPC_Pattern01Count = 358

    DPCHConstant = 359

    FACH_ParametersList_CTCH_SetupRsp = 362

    Limited_power_increase_information_Cell_SetupRqstFDD = 369

    PCH_Parameters_CTCH_SetupRsp = 374

    PCH_ParametersItem_CTCH_ReconfRqstFDD = 375

    Not_Used_376 = 376

    PICH_ParametersItem_CTCH_ReconfRqstFDD = 380

    PRACHConstant = 381

    PRACH_ParametersListIE_CTCH_ReconfRqstFDD = 383

    PUSCHConstant = 384

    RACH_Parameters_CTCH_SetupRsp = 385

    Synchronisation_Configuration_Cell_ReconfRqst = 393

    Synchronisation_Configuration_Cell_SetupRqst = 394

    Transmission_Gap_Pattern_Sequence_Information = 395

    UL_CCTrCH_InformationAddList_RL_ReconfPrepTDD = 396

    UL_CCTrCH_InformationDeleteItem_RL_ReconfRqstTDD = 397

    UL_CCTrCH_InformationDeleteList_RL_ReconfPrepTDD = 398

    UL_CCTrCH_InformationDeleteList_RL_ReconfRqstTDD = 399

    UL_CCTrCH_InformationModifyItem_RL_ReconfRqstTDD = 400

    UL_CCTrCH_InformationModifyList_RL_ReconfPrepTDD = 401

    UL_CCTrCH_InformationModifyList_RL_ReconfRqstTDD = 402

    UL_DPCH_InformationAddListIE_RL_ReconfPrepTDD = 403

    UL_DPCH_InformationModify_AddListIE_RL_ReconfPrepTDD = 405

    UL_DPCH_InformationModify_DeleteListIE_RL_ReconfPrepTDD = 406

    UL_DPCH_InformationModify_ModifyListIE_RL_ReconfPrepTDD = 407

    Unsuccessful_PDSCHSetItem_PSCH_ReconfFailureTDD = 408

    Unsuccessful_PUSCHSetItem_PSCH_ReconfFailureTDD = 409

    CommunicationContextInfoItem_Reset = 412

    CommunicationControlPortInfoItem_Reset = 414

    ResetIndicator = 416

    Unused_ProtocolIE_ID_417 = 417

    Unused_ProtocolIE_ID_418 = 418

    Unused_ProtocolIE_ID_419 = 419

    CauseLevel_SyncAdjustmntFailureTDD = 420

    CellAdjustmentInfo_SyncAdjustmntRqstTDD = 421

    CellSyncBurstTransInit_CellSyncInitiationRqstTDD = 422

    CellSyncBurstMeasureInit_CellSyncInitiationRqstTDD = 423

    CellSyncBurstTransReconfiguration_CellSyncReconfRqstTDD = 424

    CellSyncBurstMeasReconfiguration_CellSyncReconfRqstTDD = 425

    CellSyncBurstTransInfoList_CellSyncReconfRqstTDD = 426

    CellSyncBurstMeasInfoList_CellSyncReconfRqstTDD = 427

    CellSyncBurstTransReconfInfo_CellSyncReconfRqstTDD = 428

    CellSyncInfo_CellSyncReprtTDD = 429

    CSBTransmissionID = 430

    CSBMeasurementID = 431

    IntStdPhCellSyncInfoItem_CellSyncReprtTDD = 432

    NCyclesPerSFNperiod = 433

    NRepetitionsPerCyclePeriod = 434

    ReferenceClockAvailability = 435

    ReferenceSFNoffset = 436

    SyncFrameNumber = 437

    SynchronisationReportType = 438

    SynchronisationReportCharacteristics = 439

    Unsuccessful_cell_InformationRespItem_SyncAdjustmntFailureTDD = 440

    Unused_ProtocolIE_ID_443 = 443

    InformationExchangeID = 444

    InformationExchangeObjectType_InfEx_Rqst = 445

    InformationType = 446

    InformationReportCharacteristics = 447

    InformationExchangeObjectType_InfEx_Rsp = 448

    InformationExchangeObjectType_InfEx_Rprt = 449

    DPC_Mode = 450

    IPDLParameter_Information_Cell_ReconfRqstFDD = 451

    IPDLParameter_Information_Cell_SetupRqstFDD = 452

    IPDLParameter_Information_Cell_ReconfRqstTDD = 453

    IPDLParameter_Information_Cell_SetupRqstTDD = 454

    NeighbouringCellMeasurementInformation = 455

    PCCPCH_LCR_Information_Cell_SetupRqstTDD = 456

    PCH_Power_LCR_CTCH_SetupRqstTDD = 457

    PCH_Power_LCR_CTCH_ReconfRqstTDD = 458

    PICH_LCR_Parameters_CTCH_SetupRqstTDD = 459

    PRACH_LCR_ParametersList_CTCH_SetupRqstTDD = 461

    RL_InformationResponse_LCR_RL_SetupRspTDD = 463

    Secondary_CCPCH_LCR_parameterList_CTCH_SetupRqstTDD = 465

    TimeSlotConfigurationList_LCR_Cell_ReconfRqstTDD = 466

    TimeSlotConfigurationList_LCR_Cell_SetupRqstTDD = 467

    TimeslotISCP_LCR_InfoList_RL_SetupRqstTDD = 468

    TimeSlotLCR_CM_Rqst = 469

    UL_DPCH_LCR_Information_RL_SetupRqstTDD = 470

    DL_DPCH_InformationItem_LCR_RL_AdditionRqstTDD = 472

    UL_DPCH_InformationItem_LCR_RL_AdditionRqstTDD = 473

    TimeslotISCP_InformationList_LCR_RL_AdditionRqstTDD = 474

    DL_DPCH_LCR_InformationAddList_RL_ReconfPrepTDD = 475

    DL_DPCH_LCR_InformationModify_AddList_RL_ReconfPrepTDD = 477

    DL_Timeslot_LCR_InformationModify_ModifyList_RL_ReconfPrepTDD = 479

    TimeslotISCPInfoList_LCR_DL_PC_RqstTDD = 480

    UL_DPCH_LCR_InformationAddListIE_RL_ReconfPrepTDD = 481

    CellSyncBurstInfoList_CellSyncReconfRqstTDD = 482

    UL_DPCH_LCR_InformationModify_AddList = 483

    UL_TimeslotLCR_Information_RL_ReconfPrepTDD = 485

    PDSCH_AddInformation_LCR_PSCH_ReconfRqst = 486

    PDSCH_AddInformation_LCR_AddListIE_PSCH_ReconfRqst = 487

    PDSCH_ModifyInformation_LCR_PSCH_ReconfRqst = 488

    PDSCH_ModifyInformation_LCR_ModifyListIE_PSCH_ReconfRqst = 489

    PUSCH_AddInformation_LCR_PSCH_ReconfRqst = 490

    PUSCH_AddInformation_LCR_AddListIE_PSCH_ReconfRqst = 491

    PUSCH_ModifyInformation_LCR_PSCH_ReconfRqst = 492

    PUSCH_ModifyInformation_LCR_ModifyListIE_PSCH_ReconfRqst = 493

    CellAdjustmentInfoItem_SyncAdjustmentRqstTDD = 494

    TimeSlot = 495

    timeslotInfo_CellSyncInitiationRqstTDD = 496

    SyncReportType_CellSyncReprtTDD = 497

    Power_Local_Cell_Group_InformationItem_AuditRsp = 498

    Power_Local_Cell_Group_InformationItem_ResourceStatusInd = 499

    Power_Local_Cell_Group_InformationItem2_ResourceStatusInd = 500

    Power_Local_Cell_Group_InformationList_AuditRsp = 501

    Power_Local_Cell_Group_InformationList_ResourceStatusInd = 502

    Power_Local_Cell_Group_InformationList2_ResourceStatusInd = 503

    Power_Local_Cell_Group_ID = 504

    PUSCH_Info_DM_Rqst = 505

    PUSCH_Info_DM_Rsp = 506

    PUSCH_Info_DM_Rprt = 507

    TypeOfError = 508

    InitDL_Power = 509

    UL_SIRTarget = 510

    cellSyncBurstRepetitionPeriod = 511

    ReportCharacteristicsType_OnModification = 512

    SFNSFNMeasurementValueInformation = 513

    SFNSFNMeasurementThresholdInformation = 514

    TUTRANGPSMeasurementValueInformation = 515

    TUTRANGPSMeasurementThresholdInformation = 516

    CCTrCH_Initial_DL_Power_RL_SetupRqstTDD = 517

    CCTrCH_Initial_DL_Power_RL_AdditionRqstTDD = 518

    CCTrCH_Initial_DL_Power_RL_ReconfPrepTDD = 519

    Rx_Timing_Deviation_Value_LCR = 520

    Angle_Of_Arrival_Value_LCR = 521

    HS_PDSCH_HS_SCCH_E_AGCH_E_RGCH_E_HICH_MaxPower_PSCH_ReconfRqst = 522

    HS_PDSCH_HS_SCCH_ScramblingCode_PSCH_ReconfRqst = 523

    HS_PDSCH_FDD_Code_Information_PSCH_ReconfRqst = 524

    HS_SCCH_FDD_Code_Information_PSCH_ReconfRqst = 525

    HS_PDSCH_TDD_Information_PSCH_ReconfRqst = 526

    Add_To_HS_SCCH_Resource_Pool_PSCH_ReconfRqst = 527

    Modify_HS_SCCH_Resource_Pool_PSCH_ReconfRqst = 528

    Delete_From_HS_SCCH_Resource_Pool_PSCH_ReconfRqst = 529

    HSDSCH_FDD_Information = 530

    HSDSCH_FDD_Information_Response = 531

    HSDSCH_Information_to_Modify = 534

    HSDSCH_RNTI = 535

    HSDSCH_TDD_Information = 536

    HSDSCH_TDD_Information_Response = 537

    HSPDSCH_RL_ID = 541

    PrimCCPCH_RSCP_DL_PC_RqstTDD = 542

    SYNCDlCodeId_TransInitLCR_CellSyncInitiationRqstTDD = 543

    SYNCDlCodeId_MeasureInitLCR_CellSyncInitiationRqstTDD = 544

    SYNCDlCodeIdTransReconfInfoLCR_CellSyncReconfRqstTDD = 545

    SYNCDlCodeIdMeasReconfigurationLCR_CellSyncReconfRqstTDD = 546

    SYNCDlCodeIdMeasInfoList_CellSyncReconfRqstTDD = 547

    SyncDLCodeIdsMeasInfoList_CellSyncReprtTDD = 548

    SyncDLCodeIdThreInfoLCR = 549

    NSubCyclesPerCyclePeriod_CellSyncReconfRqstTDD = 550

    DwPCH_Power = 551

    AccumulatedClockupdate_CellSyncReprtTDD = 552

    HSDSCH_RearrangeList_Bearer_RearrangeInd = 553

    UL_Synchronisation_Parameters_LCR = 554

    HSDSCH_FDD_Update_Information = 555

    HSDSCH_TDD_Update_Information = 556

    DL_DPCH_TimeSlotFormat_LCR_ModifyItem_RL_ReconfPrepTDD = 558

    UL_DPCH_TimeSlotFormat_LCR_ModifyItem_RL_ReconfPrepTDD = 559

    TDD_TPC_UplinkStepSize_LCR_RL_SetupRqstTDD = 560

    TDD_TPC_UplinkStepSize_LCR_RL_AdditionRqstTDD = 561

    TDD_TPC_DownlinkStepSize_RL_AdditionRqstTDD = 562

    TDD_TPC_UplinkStepSize_InformationAdd_LCR_RL_ReconfPrepTDD = 563

    TDD_TPC_UplinkStepSize_InformationModify_LCR_RL_ReconfPrepTDD = 564

    TDD_TPC_DownlinkStepSize_InformationModify_RL_ReconfPrepTDD = 565

    TDD_TPC_DownlinkStepSize_InformationAdd_RL_ReconfPrepTDD = 566

    CCTrCH_Maximum_DL_Power_RL_SetupRqstTDD = 567

    CCTrCH_Minimum_DL_Power_RL_SetupRqstTDD = 568

    CCTrCH_Maximum_DL_Power_RL_AdditionRqstTDD = 569

    CCTrCH_Minimum_DL_Power_RL_AdditionRqstTDD = 570

    CCTrCH_Maximum_DL_Power_InformationAdd_RL_ReconfPrepTDD = 571

    CCTrCH_Minimum_DL_Power_InformationAdd_RL_ReconfPrepTDD = 572

    CCTrCH_Maximum_DL_Power_InformationModify_RL_ReconfPrepTDD = 573

    CCTrCH_Minimum_DL_Power_InformationModify_RL_ReconfPrepTDD = 574

    Maximum_DL_Power_Modify_LCR_InformationModify_RL_ReconfPrepTDD = 575

    Minimum_DL_Power_Modify_LCR_InformationModify_RL_ReconfPrepTDD = 576

    DL_DPCH_LCR_InformationModify_ModifyList_RL_ReconfRqstTDD = 577

    CCTrCH_Maximum_DL_Power_InformationModify_RL_ReconfRqstTDD = 578

    CCTrCH_Minimum_DL_Power_InformationModify_RL_ReconfRqstTDD = 579

    Initial_DL_Power_TimeslotLCR_InformationItem = 580

    Maximum_DL_Power_TimeslotLCR_InformationItem = 581

    Minimum_DL_Power_TimeslotLCR_InformationItem = 582

    HS_DSCHProvidedBitRateValueInformation = 583

    HS_DSCHRequiredPowerValueInformation = 585

    HS_DSCHRequiredPowerValue = 586

    TransmittedCarrierPowerOfAllCodesNotUsedForHSTransmission = 587

    HS_SICH_Reception_Quality = 588

    HS_SICH_Reception_Quality_Measurement_Value = 589

    HSSICH_Info_DM_Rprt = 590

    HSSICH_Info_DM_Rqst = 591

    HSSICH_Info_DM_Rsp = 592

    Best_Cell_Portions_Value = 593

    Primary_CPICH_Usage_for_Channel_Estimation = 594

    Secondary_CPICH_Information_Change = 595

    NumberOfReportedCellPortions = 596

    CellPortion_InformationItem_Cell_SetupRqstFDD = 597

    CellPortion_InformationList_Cell_SetupRqstFDD = 598

    TimeslotISCP_LCR_InfoList_RL_ReconfPrepTDD = 599

    Secondary_CPICH_Information = 600

    Received_total_wide_band_power_For_CellPortion = 601

    Unidirectional_DCH_Indicator = 602

    TimingAdjustmentValueLCR = 603

    multipleRL_dl_DPCH_InformationList = 604

    multipleRL_dl_DPCH_InformationModifyList = 605

    multipleRL_ul_DPCH_InformationList = 606

    multipleRL_ul_DPCH_InformationModifyList = 607

    RL_ID = 608

    SAT_Info_Almanac_ExtItem = 609

    HSDPA_Capability = 610

    HSDSCH_Resources_Information_AuditRsp = 611

    HSDSCH_Resources_Information_ResourceStatusInd = 612

    HSDSCH_MACdFlows_to_Add = 613

    HSDSCH_MACdFlows_to_Delete = 614

    HSDSCH_Information_to_Modify_Unsynchronised = 615

    TnlQos = 616

    Received_total_wide_band_power_For_CellPortion_Value = 617

    Transmitted_Carrier_Power_For_CellPortion = 618

    Transmitted_Carrier_Power_For_CellPortion_Value = 619

    TransmittedCarrierPowerOfAllCodesNotUsedForHS_PDSCH_HS_SCCH_E_AGCH_E_RGCHOrE_HICHTransmissionCellPortion = 620

    TransmittedCarrierPowerOfAllCodesNotUsedForHS_PDSCH_HS_SCCH_E_AGCH_E_RGCHOrE_HICHTransmissionCellPortionValue = 621

    UpPTSInterferenceValue = 622

    PrimaryCCPCH_RSCP_Delta = 623

    MeasurementRecoveryBehavior = 624

    MeasurementRecoveryReportingIndicator = 625

    MeasurementRecoverySupportIndicator = 626

    Tstd_indicator = 627

    multiple_RL_Information_RL_ReconfPrepTDD = 628

    multiple_RL_Information_RL_ReconfRqstTDD = 629

    DL_DPCH_Power_Information_RL_ReconfPrepFDD = 630

    F_DPCH_Information_RL_ReconfPrepFDD = 631

    F_DPCH_Information_RL_SetupRqstFDD = 632

    Additional_S_CCPCH_Parameters_CTCH_ReconfRqstTDD = 633

    Additional_S_CCPCH_Parameters_CTCH_SetupRqstTDD = 634

    Additional_S_CCPCH_LCR_Parameters_CTCH_ReconfRqstTDD = 635

    Additional_S_CCPCH_LCR_Parameters_CTCH_SetupRqstTDD = 636

    MICH_CFN = 637

    MICH_Information_AuditRsp = 638

    MICH_Information_ResourceStatusInd = 639

    MICH_Parameters_CTCH_ReconfRqstFDD = 640

    MICH_Parameters_CTCH_ReconfRqstTDD = 641

    MICH_Parameters_CTCH_SetupRqstFDD = 642

    MICH_Parameters_CTCH_SetupRqstTDD = 643

    Modification_Period = 644

    NI_Information_NotifUpdateCmd = 645

    S_CCPCH_InformationListExt_AuditRsp = 646

    S_CCPCH_InformationListExt_ResourceStatusInd = 647

    S_CCPCH_LCR_InformationListExt_AuditRsp = 648

    S_CCPCH_LCR_InformationListExt_ResourceStatusInd = 649

    HARQ_Preamble_Mode = 650

    Initial_DL_DPCH_TimingAdjustment = 651

    Initial_DL_DPCH_TimingAdjustment_Allowed = 652

    DLTransmissionBranchLoadValue = 653

    Power_Local_Cell_Group_choice_CM_Rqst = 654

    Power_Local_Cell_Group_choice_CM_Rsp = 655

    Power_Local_Cell_Group_choice_CM_Rprt = 656

    SynchronisationIndicator = 657

    HSDPA_And_EDCH_CellPortion_Information_PSCH_ReconfRqst = 658

    Unused_ProtocolIE_ID_659 = 659

    HS_DSCHRequiredPowerValue_For_Cell_Portion = 660

    HS_DSCHRequiredPowerValueInformation_For_CellPortion = 661

    HS_DSCHProvidedBitRateValueInformation_For_CellPortion = 662

    E_AGCH_And_E_RGCH_E_HICH_FDD_Scrambling_Code = 663

    E_AGCH_FDD_Code_Information = 664

    E_DCH_Capability = 665

    E_DCH_FDD_DL_Control_Channel_Information = 666

    E_DCH_FDD_Information = 667

    E_DCH_FDD_Information_Response = 668

    E_DCH_FDD_Information_to_Modify = 669

    E_DCH_MACdFlows_to_Add = 670

    E_DCH_MACdFlows_to_Delete = 671

    E_DCH_Resources_Information_AuditRsp = 672

    E_DCH_Resources_Information_ResourceStatusInd = 673

    E_DCH_RL_Indication = 674

    E_DCH_RL_Set_ID = 675

    E_DPCH_Information_RL_ReconfPrepFDD = 676

    E_DPCH_Information_RL_SetupRqstFDD = 677

    E_RGCH_E_HICH_FDD_Code_Information = 678

    Serving_E_DCH_RL_ID = 679

    UL_DPDCH_Indicator_For_E_DCH_Operation = 680

    FDD_S_CCPCH_FrameOffset_CTCH_SetupRqstFDD = 681

    E_DPCH_Information_RL_ReconfRqstFDD = 682

    Maximum_Target_ReceivedTotalWideBandPower = 683

    E_DCHProvidedBitRateValueInformation = 684

    HARQ_Preamble_Mode_Activation_Indicator = 685

    RL_Specific_E_DCH_Info = 686

    E_DCH_CapacityConsumptionLaw = 687

    multiple_DedicatedMeasurementValueList_TDD_DM_Rsp = 688

    multiple_DedicatedMeasurementValueList_LCR_TDD_DM_Rsp = 689

    E_DCH_RearrangeList_Bearer_RearrangeInd = 690

    Unused_ProtocolIE_ID_691 = 691

    multipleRL_dl_CCTrCH_InformationModifyList_RL_ReconfRqstTDD = 692

    Target_NonServing_EDCH_To_Total_EDCH_Power_Ratio = 693

    CellPortion_InformationItem_Cell_ReconfRqstFDD = 694

    CellPortion_InformationList_Cell_ReconfRqstFDD = 695

    multiple_PUSCH_InfoList_DM_Rsp = 696

    multiple_PUSCH_InfoList_DM_Rprt = 697

    Reference_ReceivedTotalWideBandPower = 698

    E_DCH_Serving_Cell_Change_Info_Response = 699

    HS_DSCH_Serving_Cell_Change_Info = 700

    HS_DSCH_Serving_Cell_Change_Info_Response = 701

    Serving_Cell_Change_CFN = 702

    E_DCH_HARQ_Combining_Capability = 703

    E_DCH_TTI2ms_Capability = 704

    E_DCH_SF_Capability = 705

    E_DCH_FDD_Update_Information = 706

    F_DPCH_Capability = 707

    E_DCH_Non_serving_Relative_Grant_Down_CommandsValue = 708

    HSSICH_SIRTarget = 709

    multiple_HSSICHMeasurementValueList_TDD_DM_Rsp = 710

    PLCCH_Information_AuditRsp = 711

    PLCCH_Information_ResourceStatusInd = 712

    PLCCH_Information_RL_ReconfPrepTDDLCR = 713

    PLCCH_Information_UL_TimeslotLCR_Info = 714

    PLCCH_InformationList_AuditRsp = 715

    PLCCH_InformationList_ResourceStatusInd = 716

    PLCCH_Parameters_CTCH_ReconfRqstTDD = 717

    S_CCPCH_768_Parameters_CTCH_SetupRqstTDD = 718

    PICH_768_Parameters_CTCH_SetupRqstTDD = 719

    PRACH_768_Parameters_CTCH_SetupRqstTDD = 720

    S_CCPCH_768_Parameters_CTCH_ReconfRqstTDD = 721

    PICH_768_Parameters_CTCH_ReconfRqstTDD = 722

    MICH_768_Parameters_CTCH_ReconfRqstTDD = 723

    CommonPhysicalChannelID768_CommonTrChDeletionReq = 724

    S_CCPCH_768_InformationList_AuditRsp = 725

    S_CCPCH_768_Information_AuditRsp = 726

    neighbouringTDDCellMeasurementInformation768 = 727

    PCCPCH_768_Information_Cell_SetupRqstTDD = 728

    SCH_768_Information_Cell_SetupRqstTDD = 729

    SCH_768_Information_Cell_ReconfRqstTDD = 730

    PCCPCH_768_Information_Cell_ReconfRqstTDD = 731

    P_CCPCH_768_Information_AuditRsp = 732

    PICH_768_Information_AuditRsp = 733

    PRACH_768_InformationList_AuditRsp = 734

    SCH_768_Information_AuditRsp = 735

    MICH_768_Information_AuditRsp = 736

    PRACH_768_Information = 737

    S_CCPCH_768_Information_ResourceStatusInd = 738

    P_CCPCH_768_Information_ResourceStatusInd = 739

    PICH_768_Information_ResourceStatusInd = 740

    PRACH_768_InformationList_ResourceStatusInd = 741

    SCH_768_Information_ResourceStatusInd = 742

    MICH_768_Information_ResourceStatusInd = 743

    S_CCPCH_768_InformationList_ResourceStatusInd = 744

    UL_DPCH_768_Information_RL_SetupRqstTDD = 745

    DL_DPCH_768_Information_RL_SetupRqstTDD = 746

    DL_DPCH_InformationItem_768_RL_AdditionRqstTDD = 747

    UL_DPCH_InformationItem_768_RL_AdditionRqstTDD = 748

    UL_DPCH_768_InformationAddItemIE_RL_ReconfPrepTDD = 749

    UL_DPCH_768_InformationAddListIE_RL_ReconfPrepTDD = 750

    UL_DPCH_768_InformationModify_AddItem = 751

    UL_DPCH_768_InformationModify_AddList = 752

    UL_Timeslot768_Information_RL_ReconfPrepTDD = 753

    DL_DPCH_768_InformationAddItem_RL_ReconfPrepTDD = 754

    DL_DPCH_768_InformationAddList_RL_ReconfPrepTDD = 755

    DL_DPCH_768_InformationModify_AddItem_RL_ReconfPrepTDD = 756

    DL_DPCH_768_InformationModify_AddList_RL_ReconfPrepTDD = 757

    DL_Timeslot_768_InformationModify_ModifyList_RL_ReconfPrepTDD = 758

    DPCH_ID768_DM_Rqst = 759

    multiple_DedicatedMeasurementValueList_768_TDD_DM_Rsp = 760

    DPCH_ID768_DM_Rsp = 761

    Rx_Timing_Deviation_Value_768 = 762

    DPCH_ID768_DM_Rprt = 763

    PDSCH_AddInformation_768_PSCH_ReconfRqst = 764

    PDSCH_ModifyInformation_768_PSCH_ReconfRqst = 765

    PUSCH_AddInformation_768_PSCH_ReconfRqst = 766

    PUSCH_ModifyInformation_768_PSCH_ReconfRqst = 767

    dL_HS_PDSCH_Timeslot_Information_768_PSCH_ReconfRqst = 768

    hS_SCCH_Information_768_PSCH_ReconfRqst = 769

    hS_SCCH_InformationModify_768_PSCH_ReconfRqst = 770

    hsSCCH_Specific_Information_ResponseTDD768 = 771

    E_DPCH_Information_RL_AdditionReqFDD = 772

    PDSCH_Timeslot_Format_PSCH_ReconfRqst_LCR = 775

    PUSCH_Timeslot_Format_PSCH_ReconfRqst_LCR = 780

    E_DCH_PowerOffset_for_SchedulingInfo = 782

    HSDSCH_Configured_Indicator = 783

    Rx_Timing_Deviation_Value_384_ext = 786

    RTWP_ReportingIndicator = 787

    RTWP_CellPortion_ReportingIndicator = 788

    Received_Scheduled_EDCH_Power_Share_Value = 789

    Received_Scheduled_EDCH_Power_Share_For_CellPortion_Value = 790

    Received_Scheduled_EDCH_Power_Share = 791

    Received_Scheduled_EDCH_Power_Share_For_CellPortion = 792

    tFCI_Presence = 793

    HSSICH_TPC_StepSize = 794

    E_RUCCH_InformationList_AuditRsp = 795

    E_RUCCH_InformationList_ResourceStatusInd = 796

    E_DCH_TDD_CapacityConsumptionLaw = 797

    E_RUCCH_Information = 798

    E_DCH_Information = 799

    E_DCH_Information_Response = 800

    E_DCH_Information_Reconfig = 801

    E_PUCH_Information_PSCH_ReconfRqst = 802

    Add_To_E_AGCH_Resource_Pool_PSCH_ReconfRqst = 803

    Modify_E_AGCH_Resource_Pool_PSCH_ReconfRqst = 804

    Delete_From_E_AGCH_Resource_Pool_PSCH_ReconfRqst = 805

    E_HICH_Information_PSCH_ReconfRqst = 806

    E_HICH_TimeOffset = 807

    Maximum_Generated_ReceivedTotalWideBandPowerInOtherCells = 808

    E_DCH_Serving_RL_ID = 809

    E_RUCCH_768_InformationList_AuditRsp = 810

    E_RUCCH_768_InformationList_ResourceStatusInd = 811

    E_RUCCH_768_Information = 812

    E_DCH_768_Information = 813

    E_DCH_768_Information_Reconfig = 814

    E_PUCH_Information_768_PSCH_ReconfRqst = 815

    Add_To_E_AGCH_Resource_Pool_768_PSCH_ReconfRqst = 816

    Modify_E_AGCH_Resource_Pool_768_PSCH_ReconfRqst = 817

    E_HICH_Information_768_PSCH_ReconfRqst = 818

    ExtendedPropagationDelay = 819

    Extended_Round_Trip_Time_Value = 820

    AlternativeFormatReportingIndicator = 821

    DCH_Indicator_For_E_DCH_HSDPA_Operation = 822

    Reference_ReceivedTotalWideBandPowerReporting = 823

    Reference_ReceivedTotalWideBandPowerSupportIndicator = 824

    ueCapability_Info = 825

    MAChs_ResetIndicator = 826

    Fast_Reconfiguration_Mode = 827

    Fast_Reconfiguration_Permission = 828

    BroadcastReference = 829

    BroadcastCommonTransportBearerIndication = 830

    ContinuousPacketConnectivityDTX_DRX_Capability = 831

    ContinuousPacketConnectivityDTX_DRX_Information = 832

    ContinuousPacketConnectivityHS_SCCH_less_Capability = 833

    ContinuousPacketConnectivityHS_SCCH_less_Information = 834

    ContinuousPacketConnectivityHS_SCCH_less_Information_Response = 835

    CPC_Information = 836

    MIMO_Capability = 837

    MIMO_PilotConfiguration = 838

    MBSFN_Cell_ParameterID_Cell_SetupRqstTDD = 841

    MBSFN_Cell_ParameterID_Cell_ReconfRqstTDD = 842

    S_CCPCH_Modulation = 843

    HS_PDSCH_Code_Change_Grant = 844

    HS_PDSCH_Code_Change_Indicator = 845

    SYNC_UL_Partition_LCR = 846

    E_DCH_LCR_Information = 847

    E_DCH_LCR_Information_Reconfig = 848

    E_PUCH_Information_LCR_PSCH_ReconfRqst = 852

    Add_To_E_AGCH_Resource_Pool_LCR_PSCH_ReconfRqst = 853

    Modify_E_AGCH_Resource_Pool_LCR_PSCH_ReconfRqst = 854

    Add_To_E_HICH_Resource_Pool_LCR_PSCH_ReconfRqst = 855

    Modify_E_HICH_Resource_Pool_LCR_PSCH_ReconfRqst = 856

    Delete_From_E_HICH_Resource_Pool_PSCH_ReconfRqst = 857

    E_HICH_TimeOffsetLCR = 858

    SixtyfourQAM_DL_Capability = 860

    SixteenQAM_UL_Capability = 861

    HSDSCH_MACdPDU_SizeCapability = 864

    HSDSCH_MACdPDUSizeFormat = 865

    MaximumMACdPDU_SizeExtended = 866

    F_DPCH_SlotFormat = 870

    F_DPCH_SlotFormatCapability = 871

    LCRTDD_uplink_Physical_Channel_Capability = 872

    Extended_RNC_ID = 873

    Max_UE_DTX_Cycle = 874

    Secondary_CCPCH_SlotFormat_Extended = 876

    MBSFN_Only_Mode_Indicator_Cell_SetupRqstTDD_LCR = 878

    MBSFN_Only_Mode_Capability = 879

    Time_Slot_Parameter_ID = 880

    Additional_failed_HS_SICH = 881

    Additional_missed_HS_SICH = 882

    Additional_total_HS_SICH = 883

    Additional_HS_SICH_Reception_Quality_Measurement_Value = 884

    GANSS_Common_Data = 887

    GANSS_Information = 888

    GANSS_Generic_Data = 889

    TUTRANGANSSMeasurementThresholdInformation = 890

    TUTRANGANSSMeasurementValueInformation = 891

    ModulationPO_MBSFN = 892

    Enhanced_FACH_Capability = 895

    Enhanced_PCH_Capability = 896

    HSDSCH_Common_System_InformationFDD = 897

    HSDSCH_Common_System_Information_ResponseFDD = 898

    HSDSCH_Paging_System_InformationFDD = 899

    HSDSCH_Paging_System_Information_ResponseFDD = 900

    MBMS_Capability = 901

    Ext_Reference_E_TFCI_PO = 902

    Ext_Max_Bits_MACe_PDU_non_scheduled = 903

    HARQ_MemoryPartitioningInfoExtForMIMO = 904

    MIMO_ActivationIndicator = 905

    MIMO_Mode_Indicator = 906

    MIMO_N_M_Ratio = 907

    IPMulticastIndication = 908

    IPMulticastDataBearerIndication = 909

    TransportBearerNotSetupIndicator = 910

    TransportBearerNotRequestedIndicator = 911

    TimeSlotConfigurationList_LCR_CTCH_SetupRqstTDD = 912

    Cell_Frequency_List_Information_LCR_MulFreq_AuditRsp = 913

    Cell_Frequency_List_InformationItem_LCR_MulFreq_AuditRsp = 914

    Cell_Frequency_List_LCR_MulFreq_Cell_SetupRqstTDD = 915

    UARFCN_Adjustment = 916

    Cell_Frequency_List_Information_LCR_MulFreq_ResourceStatusInd = 917

    Cell_Frequency_List_InformationItem_LCR_MulFreq_ResourceStatusInd = 918

    UPPCHPositionLCR = 919

    UPPCH_LCR_Parameters_CTCH_ReconfRqstTDD = 920

    UPPCH_LCR_InformationList_AuditRsp = 921

    UPPCH_LCR_InformationItem_AuditRsp = 922

    UPPCH_LCR_InformationList_ResourceStatusInd = 923

    UPPCH_LCR_InformationItem_ResourceStatusInd = 924

    multipleFreq_dL_HS_PDSCH_Timeslot_Information_LCR_PSCH_ReconfRqst = 925

    number_Of_Supported_Carriers = 926

    multipleFreq_HSPDSCH_InformationList_ResponseTDDLCR = 927

    Unsuccessful_UARFCNItem_PSCH_ReconfFailureTDD = 928

    multipleFreq_HS_DSCH_Resources_InformationList_AuditRsp = 929

    multipleFreq_HS_DSCH_Resources_InformationList_ResourceStatusInd = 930

    UARFCNSpecificCauseList = 931

    tSN_Length = 932

    MultipleFreq_DL_HS_PDSCH_Timeslot_Information_LCRItem_PSCH_ReconfRqst = 933

    multicarrier_number = 934

    Extended_HS_SCCH_ID = 935

    Extended_HS_SICH_ID = 936

    HSSICH_InfoExt_DM_Rqst = 937

    Delete_From_HS_SCCH_Resource_PoolExt_PSCH_ReconfRqst = 938

    HS_SCCH_InformationExt_LCR_PSCH_ReconfRqst = 939

    HS_SCCH_InformationModifyExt_LCR_PSCH_ReconfRqst = 940

    PowerControlGAP = 941

    MBSFN_SpecialTimeSlot_LCR = 942

    Common_MACFlows_to_DeleteFDD = 943

    Paging_MACFlows_to_DeleteFDD = 944

    E_TFCI_Boost_Information = 945

    SixteenQAM_UL_Operation_Indicator = 946

    SixtyfourQAM_UsageAllowedIndicator = 947

    SixtyfourQAM_DL_UsageIndicator = 948

    Default_Serving_Grant_in_DTX_Cycle2 = 949

    Maximum_Target_ReceivedTotalWideBandPower_LCR = 950

    E_DPDCH_PowerInterpolation = 951

    Extended_E_DCH_LCRTDD_PhysicalLayerCategory = 952

    MultipleFreq_E_DCH_Resources_InformationList_AuditRsp = 953

    MultipleFreq_E_DCH_Resources_InformationList_ResourceStatusInd = 954

    MultipleFreq_E_PUCH_Timeslot_InformationList_LCR_PSCH_ReconfRqst = 955

    MultipleFreq_E_PUCH_Timeslot_Information_LCRItem_PSCH_ReconfRqst = 956

    Extended_E_HICH_ID_TDD = 957

    ContinuousPacketConnectivityHS_SCCH_less_Deactivate_Indicator = 958

    E_DCH_MACdPDU_SizeCapability = 959

    E_DCH_MACdPDUSizeFormat = 960

    MaximumNumber_Of_Retransmission_for_Scheduling_Info_LCRTDD = 961

    E_DCH_RetransmissionTimer_for_SchedulingInfo_LCRTDD = 962

    E_HICH_TimeOffset_Extension = 963

    MultipleFreq_E_HICH_TimeOffsetLCR = 964

    E_PUCH_PowerControlGAP = 965

    HSDSCH_TBSizeTableIndicator = 966

    E_DCH_DL_Control_Channel_Change_Information = 967

    E_DCH_DL_Control_Channel_Grant_Information = 968

    DGANSS_Corrections_Req = 969

    UE_with_enhanced_HS_SCCH_support_indicator = 970

    AdditionalTimeSlotListLCR = 971

    AdditionalMeasurementValueList = 972

    E_AGCH_Table_Choice = 978

    PLCCH_parameters = 981

    E_RUCCH_parameters = 982

    E_RUCCH_768_parameters = 983

    HS_Cause = 984

    E_Cause = 985

    Common_EDCH_Capability = 987

    E_AI_Capability = 988

    Common_EDCH_System_InformationFDD = 989

    Common_UL_MACFlows_to_DeleteFDD = 990

    Common_EDCH_MACdFlows_to_DeleteFDD = 991

    Common_EDCH_System_Information_ResponseFDD = 992

    Cell_ERNTI_Status_Information = 993

    Enhanced_UE_DRX_Capability = 994

    Enhanced_UE_DRX_InformationFDD = 995

    TransportBearerRequestIndicator = 996

    SixtyfourQAM_DL_MIMO_Combined_Capability = 997

    E_RNTI = 998

    MinimumReducedE_DPDCH_GainFactor = 999

    GANSS_Time_ID = 1000

    GANSS_AddIonoModelReq = 1001

    GANSS_EarthOrientParaReq = 1002

    GANSS_AddNavigationModelsReq = 1003

    GANSS_AddUTCModelsReq = 1004

    GANSS_AuxInfoReq = 1005

    GANSS_SBAS_ID = 1006

    GANSS_ID = 1007

    GANSS_Additional_Ionospheric_Model = 1008

    GANSS_Earth_Orientation_Parameters = 1009

    GANSS_Additional_Time_Models = 1010

    GANSS_Additional_Navigation_Models = 1011

    GANSS_Additional_UTC_Models = 1012

    GANSS_Auxiliary_Information = 1013

    ERACH_CM_Rqst = 1014

    ERACH_CM_Rsp = 1015

    ERACH_CM_Rprt = 1016

    EDCH_RACH_Report_Value = 1017

    EDCH_RACH_Report_IncrDecrThres = 1018

    EDCH_RACH_Report_ThresholdInformation = 1019

    E_DPCCH_Power_Boosting_Capability = 1020

    HSDSCH_Common_System_InformationLCR = 1021

    HSDSCH_Paging_System_InformationLCR = 1023

    HSDSCH_Paging_System_Information_ResponseLCR = 1024

    Common_MACFlows_to_DeleteLCR = 1025

    Paging_MACFlows_to_DeleteLCR = 1026

    Common_EDCH_System_InformationLCR = 1027

    Common_UL_MACFlows_to_DeleteLCR = 1028

    Common_EDCH_MACdFlows_to_DeleteLCR = 1029

    Common_EDCH_System_Information_ResponseLCR = 1030

    Enhanced_UE_DRX_CapabilityLCR = 1031

    Enhanced_UE_DRX_InformationLCR = 1032

    HSDSCH_PreconfigurationSetup = 1033

    HSDSCH_PreconfigurationInfo = 1034

    NoOfTargetCellHS_SCCH_Order = 1035

    EnhancedHSServingCC_Abort = 1036

    Additional_HS_Cell_Information_RL_Setup = 1037

    Additional_HS_Cell_Information_Response = 1038

    Additional_HS_Cell_Information_RL_Addition = 1039

    Additional_HS_Cell_Change_Information_Response = 1040

    Additional_HS_Cell_Information_RL_Reconf_Prep = 1041

    Additional_HS_Cell_Information_RL_Reconf_Req = 1042

    Additional_HS_Cell_Information_RL_Param_Upd = 1043

    Multi_Cell_Capability_Info = 1044

    IMB_Parameters = 1045

    MACes_Maximum_Bitrate_LCR = 1046

    Semi_PersistentScheduling_CapabilityLCR = 1047

    E_DCH_Semi_PersistentScheduling_Information_LCR = 1048

    HS_DSCH_Semi_PersistentScheduling_Information_LCR = 1049

    Add_To_Non_HS_SCCH_Associated_HS_SICH_Resource_Pool_LCR_PSCH_ReconfRqst = 1050

    Modify_Non_HS_SCCH_Associated_HS_SICH_Resource_Pool_LCR_PSCH_ReconfRqst = 1051

    Delete_From_Non_HS_SCCH_Associated_HS_SICH_Resource_Pool_LCR_PSCH_ReconfRqst = 1052

    ContinuousPacketConnectivity_DRX_CapabilityLCR = 1053

    ContinuousPacketConnectivity_DRX_InformationLCR = 1054

    ContinuousPacketConnectivity_DRX_Information_ResponseLCR = 1055

    CPC_InformationLCR = 1056

    HS_DSCH_Semi_PersistentScheduling_Information_ResponseLCR = 1057

    E_DCH_Semi_PersistentScheduling_Information_ResponseLCR = 1058

    E_AGCH_UE_Inactivity_Monitor_Threshold = 1059

    IdleIntervalInformation = 1063

    GANSS_alm_keplerianNAVAlmanac = 1064

    GANSS_alm_keplerianReducedAlmanac = 1065

    GANSS_alm_keplerianMidiAlmanac = 1066

    GANSS_alm_keplerianGLONASS = 1067

    GANSS_alm_ecefSBASAlmanac = 1068

    HSSICH_ReferenceSignal_InformationLCR = 1070

    MIMO_ReferenceSignal_InformationListLCR = 1071

    MIMO_SFMode_For_HSPDSCHDualStream = 1072

    MIMO_SFMode_Supported_For_HSPDSCHDualStream = 1073

    UE_Selected_MBMS_Service_Information = 1074

    MultiCarrier_HSDSCH_Physical_Layer_Category = 1077

    Common_E_DCH_HSDPCCH_Capability = 1078

    DL_RLC_PDU_Size_Format = 1079

    HSSICH_ReferenceSignal_InformationModifyLCR = 1080

    schedulingPriorityIndicator = 1081

    TimeSlotMeasurementValueListLCR = 1082

    UE_SupportIndicatorExtension = 1085

    Single_Stream_MIMO_ActivationIndicator = 1088

    Single_Stream_MIMO_Capability = 1089

    Single_Stream_MIMO_Mode_Indicator = 1090

    Dual_Band_Capability_Info = 1091

    UE_AggregateMaximumBitRate = 1092

    UE_AggregateMaximumBitRate_Enforcement_Indicator = 1093

    MIMO_Power_Offset_For_S_CPICH_Capability = 1101

    MIMO_PilotConfigurationExtension = 1102

    TxDiversityOnDLControlChannelsByMIMOUECapability = 1103

    ULTimeslotISCPValue_For_CellPortion = 1104

    UpPTSInterferenceValue_For_CellPortion = 1105

    Best_Cell_Portions_ValueLCR = 1106

    Transmitted_Carrier_Power_For_CellPortion_ValueLCR = 1107

    Received_total_wide_band_power_For_CellPortion_ValueLCR = 1108

    UL_TimeslotISCP_For_CellPortion_Value = 1109

    HS_DSCHRequiredPowerValueInformation_For_CellPortionLCR = 1110

    HS_DSCHProvidedBitRateValueInformation_For_CellPortionLCR = 1111

    E_DCHProvidedBitRateValueInformation_For_CellPortion = 1112

    UpPTSInterference_For_CellPortion_Value = 1113

    NumberOfReportedCellPortionsLCR = 1114

    CellPortion_CapabilityLCR = 1115

    TransmittedCarrierPowerOfAllCodesNotUsedForHS_PDSCH_HS_SCCH_E_AGCHOrE_HICHTransmissionCellPortionValue = 1116

    TransmittedCarrierPowerOfAllCodesNotUsedForHS_PDSCH_HS_SCCH_E_AGCHOrE_HICHTransmissionCellPortion = 1117

    ActivationInformation = 1119

    Additional_EDCH_Cell_Information_RL_Setup_Req = 1120

    Additional_EDCH_Cell_Information_Response = 1121

    Additional_EDCH_Cell_Information_RL_Add_Req = 1122

    Additional_EDCH_Cell_Information_Response_RL_Add = 1123

    Additional_EDCH_Cell_Information_RL_Reconf_Prep = 1124

    Additional_EDCH_Cell_Information_RL_Reconf_Req = 1125

    Additional_EDCH_Cell_Information_Bearer_Rearrangement = 1126

    Additional_EDCH_Cell_Information_RL_Param_Upd = 1127

    Additional_EDCH_Preconfiguration_Information = 1128

    EDCH_Indicator = 1129

    HS_DSCH_SPS_Reservation_Indicator = 1131

    E_DCH_SPS_Reservation_Indicator = 1132

    MultipleFreq_HARQ_MemoryPartitioning_InformationList = 1133

    Ul_common_E_DCH_MACflow_Specific_InfoResponseListLCR_Ext = 1134

    RepetitionPeriodIndex = 1135

    MidambleShiftLCR = 1136

    MaxHSDSCH_HSSCCH_Power_per_CELLPORTION = 1137

    DormantModeIndicator = 1138

    DiversityMode = 1139

    TransmitDiversityIndicator = 1140

    NonCellSpecificTxDiversity = 1141

    Cell_Capability_Container = 1142

    E_RNTI_List_Request = 1143

    E_RNTI_List = 1144

    PowerControlGAP_For_CellFACHLCR = 1145

    UL_Synchronisation_Parameters_For_FACHLCR = 1147

    HS_DSCH_SPS_Operation_Indicator = 1148

    HSDSCH_RNTI_For_FACH = 1149

    E_RNTI_For_FACH = 1150

    Out_of_Sychronization_Window = 1151

    Max_RTWP_perUARFCN_Information_LCR_PSCH_ReconfRqst = 1152

    E_HICH_TimeOffset_ReconfFailureTDD = 1153

    HSSCCH_TPC_StepSize = 1154

    TS0_CapabilityLCR = 1155

    UE_TS0_CapabilityLCR = 1156

    Common_System_Information_ResponseLCR = 1157

    Additional_EDCH_Cell_Information_ResponseRLReconf = 1158

    Multicell_EDCH_InformationItemIEs = 1159

    Multicell_EDCH_RL_Specific_InformationItemIEs = 1160

    Add_To_Non_HS_SCCH_Associated_HS_SICH_Resource_Pool_LCR_PSCH_ReconfRqst_Ext = 1161

    Modify_Non_HS_SCCH_Associated_HS_SICH_Resource_Pool_LCR_PSCH_ReconfRqst_Ext = 1162

    Delete_From_Non_HS_SCCH_Associated_HS_SICH_Resource_Pool_LCR_PSCH_ReconfRqst_Ext = 1163

    Initial_DL_Transmission_Power = 1164

    Maximum_DL_Power = 1165

    Minimum_DL_Power = 1166

    DCH_MeasurementOccasion_Information = 1167

    AssociatedPhsicalChannelID = 1168

    DGNSS_ValidityPeriod = 1169

    PhysicalChannelID_for_CommonERNTI_RequestedIndicator = 1170

    PrecodingWeightSetRestriction = 1171

    Treset_Usage_Indicator = 1172

    Non_Serving_RL_Preconfig_Info = 1173

    Non_Serving_RL_Preconfig_Setup = 1174

    Non_Serving_RL_Preconfig_Removal = 1175

    Additional_E_DCH_Non_Serving_RL_Preconfiguration_Setup = 1176

    Additional_E_DCH_New_non_serving_RL_E_DCH_FDD_DL_Control_Channel_InfoList = 1177

    Ul_common_E_DCH_MACflow_Specific_InfoListLCR_Ext = 1178

    CommonMACFlow_Specific_InfoList_ResponseLCR_Ext = 1179

    Enabling_Delay_Ext_LCR = 1180

    OrdinalNumberOfFrequency = 1181

    Multicell_EDCH_Restriction = 1183

    completeAlmanacProvided = 1184

    ganss_Delta_T = 1185

    Cell_Capability_Container_TDD_LCR = 1186

    Multi_Carrier_EDCH_Setup = 1187

    Multi_Carrier_EDCH_Reconfigure = 1188

    Multi_Carrier_EDCH_Response = 1189

    SNPL_Carrier_Group_Indicator = 1190

    MU_MIMO_Capability_ContainerLCR = 1191

    MU_MIMO_InformationLCR = 1192

    MU_MIMO_Information_Response = 1193

    MU_MIMO_Information_To_ReconfigureLCR = 1194

    HS_SCCH_Inactivity_Threshold_for_UE_DRX_Cycle_LCR_Ext = 1195

    Adaptive_Special_Burst_Power_CapabilityLCR = 1196

    Usefulness_Of_Battery_Optimization = 1197

    Multi_Carrier_E_DCH_LCRTDD_PhysicalLayerCategory = 1198

    Common_HSDSCH_RNTI_List = 1199

    CommonEDCH_AdditionalTransmissionBackOff = 1200

    In_Sync_Information_LCR = 1201

    Puncturing_Handling_in_First_Rate_Matching_Stage = 1202

    ERNTI_Release_Status = 1203

    UE_Status_Update_Confirm_Indicator = 1204

    Max_RTWP_perCellPortion_InformationList_LCR_PSCH_ReconfRqst = 1205

    AOA_per_CELL_Portion_LCR = 1206

    UL_CLTD_Information = 1208

    UL_CLTD_Information_Reconf = 1209

    UL_CLTD_State_Update_Information = 1211

    Affected_HSDSCH_Serving_Cell_List = 1212

    Support_of_Dynamic_DTXDRX_Related_HS_SCCH_Order = 1213

    CPC_RecoveryReport = 1214

    FTPICH_Information = 1215

    FTPICH_Information_Reconf = 1216

    UE_RF_Band_CapabilityLCR = 1217

    E_AGCH_PowerOffset = 1218

    E_RGCH_PowerOffset = 1219

    E_HICH_PowerOffset = 1220

    HSDSCH_Common_System_Information_ResponseLCR = 1222

    UE_transmission_power_headroom = 1225

    MIMO_withfourtransmitantennas_ActivationIndicator = 1226

    MIMO_withfourtransmitantennas_Mode_Indicator = 1227

    MIMO_withfourtransmitantennas_PilotConfiguration = 1228

    DualStream_MIMO_withfourtransmitantennas_ActivationIndicator = 1229

    DualStream_MIMO_withfourtransmitantennas_Mode_Indicator = 1230

    UL_MIMO_Information = 1231

    UL_MIMO_Reconfiguration = 1232

    UL_MIMO_DL_Control_Channel_Information = 1233

    SixtyfourQAM_UL_Operation_Indicator = 1234

    Common_E_DCH_Implicit_Release_Timer = 1236

    Multiflow_Information = 1237

    Multiflow_Reconfiguration = 1238

    Multiflow_OrdinalNumberOfFrequency = 1239

    Concurrent_Deployment_of_2msand10ms_TTI = 1240

    Common_EDH_Preamble_Control_Information_extension_Type1 = 1241

    Common_EDH_Preamble_Control_Information_extension_Type2 = 1242

    Common_EDH_Preamble_Control_Information_extension_Type3 = 1243

    NodeB_Triggered_HSDPCCH_Transmission_Information = 1244

    Per_HARQ_Activiation_and_Deactiviation = 1245

    Coffset = 1246

    Common_E_DCH_MAC_d_flow_info_Concurrent_TTI = 1247

    Serving_Grant_Value_for_Concurrent_Deployment_of_2msand10ms_TTI = 1248

    Two_ms_Grant_E_DCH_RACH_Resources = 1249

    Two_ms_Overridden_E_DCH_RACH_Resources = 1250

    Two_ms_Denied_E_DCH_RACH_Resources = 1251

    Further_Enhanced_UE_DRX_InformationFDD = 1252

    Common_E_RGCH_Operation_Indicator = 1253

    Common_E_RGCH_InfoFDD = 1254

    PrecoderWeightSetRestriction = 1255

    Non_rectangular_resource_allocation_indicator = 1256

    Non_rectangular_resource_timeslot_set = 1257

    UE_Support_of_non_rectangular_resource_allocation = 1258

    DBDS_CorrectionsReq = 1267

    DBDS_Corrections = 1268

    BDS_IonosphericGridModelReq = 1269

    BDS_Ionospheric_Grid_Model = 1270

    GANSS_alm_keplerianBDSAlmanac = 1271

    Assisting_RepetitionFactors = 1276

    UE_Measurement_Forwarding = 1277

    UPH_Filtering_Measurement_Forwarding_Request = 1278

    TTI_Update_Indicator = 1279

    CQI_Feedback_Cycle2 = 1280

    CQI_Cycle_Switch_Timer = 1281

    UE_DRX_Cycle2 = 1282

    Inactivity_Threshold_for_UE_DRX_Cycle2 = 1283

    DTX_Information2 = 1284

    BCH_Parameters = 1286

    BCH_Parameters_CTCH_SetupRsp = 1287

    BCH_Parameters_CTCH_ReconfRqstFDD = 1288

    BCH_mappedOnSCCPCH_Indication = 1291

    DCH_ENH_Information = 1292

    DCH_ENH_Information_Reconf = 1293

    Gainfactors_10ms_mode = 1294

    E_DCH_Decoupling_Indication = 1295

    Radio_Links_without_DPCH_FDPCH_Indication = 1296

    UL_DPCCH2_Information = 1297

    UL_DPCCH2_Information_Reconf = 1298

    ImplicitGrantHandling = 1299

    MinimumTEBSthreshold = 1300

    ActivationDelay = 1301

    Fast_TTI_switching_Mode_synchronized = 1302

    Fast_TTI_switching_Mode_unsynchronized = 1303

    Fast_TTI_switching_Mode_Supported = 1304

    Dual_Band_EDCH_Capability = 1305

    Improved_Synchronized_Indicator = 1306

    Downlink_TPC_enhancements_Information = 1307

    Downlink_TPC_enhancements_Reconf = 1308

    TPC_slot_position = 1309

    E_RNTI_Set = 1310

    DL_TBS = 1311

    HS_SCCH_DRX_InformationFDD = 1312

    Dual_Cell_EDCH_Enhancements_Information = 1313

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
