# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""XnAP elementary procedure codes, 3GPP TS 38.423.
======================================================

.. module:: pcapkit.const.xnap.procedure_code

This module contains the constant enumeration for **XnAP elementary procedure codes, 3GPP TS 38.423.**,
which is automatically generated from :class:`pcapkit.vendor.xnap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] XnAP elementary procedure codes, 3GPP TS 38.423."""

    handoverPreparation = 0

    sNStatusTransfer = 1

    handoverCancel = 2

    retrieveUEContext = 3

    rANPaging = 4

    xnUAddressIndication = 5

    uEContextRelease = 6

    sNGRANnodeAdditionPreparation = 7

    sNGRANnodeReconfigurationCompletion = 8

    mNGRANnodeinitiatedSNGRANnodeModificationPreparation = 9

    sNGRANnodeinitiatedSNGRANnodeModificationPreparation = 10

    mNGRANnodeinitiatedSNGRANnodeRelease = 11

    sNGRANnodeinitiatedSNGRANnodeRelease = 12

    sNGRANnodeCounterCheck = 13

    sNGRANnodeChange = 14

    rRCTransfer = 15

    xnRemoval = 16

    xnSetup = 17

    nGRANnodeConfigurationUpdate = 18

    cellActivation = 19

    reset = 20

    errorIndication = 21

    privateMessage = 22

    notificationControl = 23

    activityNotification = 24

    e_UTRA_NR_CellResourceCoordination = 25

    secondaryRATDataUsageReport = 26

    deactivateTrace = 27

    traceStart = 28

    handoverSuccess = 29

    conditionalHandoverCancel = 30

    earlyStatusTransfer = 31

    failureIndication = 32

    handoverReport = 33

    resourceStatusReportingInitiation = 34

    resourceStatusReporting = 35

    mobilitySettingsChange = 36

    accessAndMobilityIndication = 37

    cellTrafficTrace = 38

    RANMulticastGroupPaging = 39

    scgFailureInformationReport = 40

    ProcedureCode41_NotToBeUsed = 41

    scgFailureTransfer = 42

    f1CTrafficTransfer = 43

    iABTransportMigrationManagement = 44

    iABTransportMigrationModification = 45

    iABResourceCoordination = 46

    retrieveUEContextConfirm = 47

    cPCCancel = 48

    partialUEContextTransfer = 49

    rachIndication = 50

    dataCollectionReportingInitiation = 51

    dataCollectionReporting = 52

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
