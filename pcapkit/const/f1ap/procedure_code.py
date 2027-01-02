# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""F1AP elementary procedure codes, 3GPP TS 38.473.
======================================================

.. module:: pcapkit.const.f1ap.procedure_code

This module contains the constant enumeration for **F1AP elementary procedure codes, 3GPP TS 38.473.**,
which is automatically generated from :class:`pcapkit.vendor.f1ap.procedure_code.ProcedureCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ProcedureCode']


class ProcedureCode(EnumRegistry, IntEnum):
    """[ProcedureCode] F1AP elementary procedure codes, 3GPP TS 38.473."""

    Reset = 0

    F1Setup = 1

    ErrorIndication = 2

    gNBDUConfigurationUpdate = 3

    gNBCUConfigurationUpdate = 4

    UEContextSetup = 5

    UEContextRelease = 6

    UEContextModification = 7

    UEContextModificationRequired = 8

    procedure_code_9_not_to_be_used = 9

    UEContextReleaseRequest = 10

    InitialULRRCMessageTransfer = 11

    DLRRCMessageTransfer = 12

    ULRRCMessageTransfer = 13

    privateMessage = 14

    UEInactivityNotification = 15

    GNBDUResourceCoordination = 16

    SystemInformationDeliveryCommand = 17

    Paging = 18

    Notify = 19

    WriteReplaceWarning = 20

    PWSCancel = 21

    PWSRestartIndication = 22

    PWSFailureIndication = 23

    GNBDUStatusIndication = 24

    RRCDeliveryReport = 25

    F1Removal = 26

    NetworkAccessRateReduction = 27

    TraceStart = 28

    DeactivateTrace = 29

    DUCURadioInformationTransfer = 30

    CUDURadioInformationTransfer = 31

    BAPMappingConfiguration = 32

    GNBDUResourceConfiguration = 33

    IABTNLAddressAllocation = 34

    IABUPConfigurationUpdate = 35

    resourceStatusReportingInitiation = 36

    resourceStatusReporting = 37

    accessAndMobilityIndication = 38

    accessSuccess = 39

    cellTrafficTrace = 40

    PositioningMeasurementExchange = 41

    PositioningAssistanceInformationControl = 42

    PositioningAssistanceInformationFeedback = 43

    PositioningMeasurementReport = 44

    PositioningMeasurementAbort = 45

    PositioningMeasurementFailureIndication = 46

    PositioningMeasurementUpdate = 47

    TRPInformationExchange = 48

    PositioningInformationExchange = 49

    PositioningActivation = 50

    PositioningDeactivation = 51

    E_CIDMeasurementInitiation = 52

    E_CIDMeasurementFailureIndication = 53

    E_CIDMeasurementReport = 54

    E_CIDMeasurementTermination = 55

    PositioningInformationUpdate = 56

    ReferenceTimeInformationReport = 57

    ReferenceTimeInformationReportingControl = 58

    BroadcastContextSetup = 59

    BroadcastContextRelease = 60

    BroadcastContextReleaseRequest = 61

    BroadcastContextModification = 62

    MulticastGroupPaging = 63

    MulticastContextSetup = 64

    MulticastContextRelease = 65

    MulticastContextReleaseRequest = 66

    MulticastContextModification = 67

    MulticastDistributionSetup = 68

    MulticastDistributionRelease = 69

    PDCMeasurementInitiation = 70

    PDCMeasurementReport = 71

    procedure_code_72_not_to_be_used = 72

    procedure_code_73_not_to_be_used = 73

    procedure_code_74_not_to_be_used = 74

    pRSConfigurationExchange = 75

    measurementPreconfiguration = 76

    measurementActivation = 77

    QoEInformationTransfer = 78

    PDCMeasurementTerminationCommand = 79

    PDCMeasurementFailureIndication = 80

    PosSystemInformationDeliveryCommand = 81

    DUCUCellSwitchNotification = 82

    CUDUCellSwitchNotification = 83

    DUCUTAInformationTransfer = 84

    CUDUTAInformationTransfer = 85

    QoEInformationTransferControl = 86

    RachIndication = 87

    TimingSynchronisationStatus = 88

    TimingSynchronisationStatusReport = 89

    MIABF1SetupTriggering = 90

    MIABF1SetupOutcomeNotification = 91

    MulticastContextNotification = 92

    MulticastCommonConfiguration = 93

    BroadcastTransportResourceRequest = 94

    DUCUAccessAndMobilityIndication = 95

    SRSInformationReservationNotification = 96

    CUDUMobilityInitiationRequest = 97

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
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ProcedureCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
