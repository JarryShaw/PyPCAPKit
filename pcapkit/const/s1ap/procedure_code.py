# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""S1AP elementary procedure codes, 3GPP TS 36.413.
======================================================

.. module:: pcapkit.const.s1ap.procedure_code

This module contains the constant enumeration for **S1AP elementary procedure codes, 3GPP TS 36.413.**,
which is automatically generated from :class:`pcapkit.vendor.s1ap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] S1AP elementary procedure codes, 3GPP TS 36.413."""

    HandoverPreparation = 0

    HandoverResourceAllocation = 1

    HandoverNotification = 2

    PathSwitchRequest = 3

    HandoverCancel = 4

    E_RABSetup = 5

    E_RABModify = 6

    E_RABRelease = 7

    E_RABReleaseIndication = 8

    InitialContextSetup = 9

    Paging = 10

    downlinkNASTransport = 11

    initialUEMessage = 12

    uplinkNASTransport = 13

    Reset = 14

    ErrorIndication = 15

    NASNonDeliveryIndication = 16

    S1Setup = 17

    UEContextReleaseRequest = 18

    DownlinkS1cdma2000tunnelling = 19

    UplinkS1cdma2000tunnelling = 20

    UEContextModification = 21

    UECapabilityInfoIndication = 22

    UEContextRelease = 23

    eNBStatusTransfer = 24

    MMEStatusTransfer = 25

    DeactivateTrace = 26

    TraceStart = 27

    TraceFailureIndication = 28

    ENBConfigurationUpdate = 29

    MMEConfigurationUpdate = 30

    LocationReportingControl = 31

    LocationReportingFailureIndication = 32

    LocationReport = 33

    OverloadStart = 34

    OverloadStop = 35

    WriteReplaceWarning = 36

    eNBDirectInformationTransfer = 37

    MMEDirectInformationTransfer = 38

    PrivateMessage = 39

    eNBConfigurationTransfer = 40

    MMEConfigurationTransfer = 41

    CellTrafficTrace = 42

    Kill = 43

    downlinkUEAssociatedLPPaTransport = 44

    uplinkUEAssociatedLPPaTransport = 45

    downlinkNonUEAssociatedLPPaTransport = 46

    uplinkNonUEAssociatedLPPaTransport = 47

    UERadioCapabilityMatch = 48

    PWSRestartIndication = 49

    E_RABModificationIndication = 50

    PWSFailureIndication = 51

    RerouteNASRequest = 52

    UEContextModificationIndication = 53

    ConnectionEstablishmentIndication = 54

    UEContextSuspend = 55

    UEContextResume = 56

    NASDeliveryIndication = 57

    RetrieveUEInformation = 58

    UEInformationTransfer = 59

    eNBCPRelocationIndication = 60

    MMECPRelocationIndication = 61

    SecondaryRATDataUsageReport = 62

    UERadioCapabilityIDMapping = 63

    HandoverSuccess = 64

    eNBEarlyStatusTransfer = 65

    MMEEarlyStatusTransfer = 66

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
