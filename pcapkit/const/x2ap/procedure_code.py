# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""X2AP elementary procedure codes, 3GPP TS 36.423.
======================================================

.. module:: pcapkit.const.x2ap.procedure_code

This module contains the constant enumeration for **X2AP elementary procedure codes, 3GPP TS 36.423.**,
which is automatically generated from :class:`pcapkit.vendor.x2ap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] X2AP elementary procedure codes, 3GPP TS 36.423."""

    handoverPreparation = 0

    handoverCancel = 1

    loadIndication = 2

    errorIndication = 3

    snStatusTransfer = 4

    uEContextRelease = 5

    x2Setup = 6

    reset = 7

    eNBConfigurationUpdate = 8

    resourceStatusReportingInitiation = 9

    resourceStatusReporting = 10

    privateMessage = 11

    mobilitySettingsChange = 12

    rLFIndication = 13

    handoverReport = 14

    cellActivation = 15

    x2Release = 16

    x2APMessageTransfer = 17

    x2Removal = 18

    seNBAdditionPreparation = 19

    seNBReconfigurationCompletion = 20

    meNBinitiatedSeNBModificationPreparation = 21

    seNBinitiatedSeNBModification = 22

    meNBinitiatedSeNBRelease = 23

    seNBinitiatedSeNBRelease = 24

    seNBCounterCheck = 25

    retrieveUEContext = 26

    sgNBAdditionPreparation = 27

    sgNBReconfigurationCompletion = 28

    meNBinitiatedSgNBModificationPreparation = 29

    sgNBinitiatedSgNBModification = 30

    meNBinitiatedSgNBRelease = 31

    sgNBinitiatedSgNBRelease = 32

    sgNBCounterCheck = 33

    sgNBChange = 34

    rRCTransfer = 35

    endcX2Setup = 36

    endcConfigurationUpdate = 37

    secondaryRATDataUsageReport = 38

    endcCellActivation = 39

    endcPartialReset = 40

    eUTRANRCellResourceCoordination = 41

    SgNBActivityNotification = 42

    endcX2Removal = 43

    dataForwardingAddressIndication = 44

    gNBStatusIndication = 45

    deactivateTrace = 46

    traceStart = 47

    endcConfigurationTransfer = 48

    handoverSuccess = 49

    conditionalHandoverCancel = 50

    earlyStatusTransfer = 51

    cellTrafficTrace = 52

    endcresourceStatusReporting = 53

    endcresourceStatusReportingInitiation = 54

    f1CTrafficTransfer = 55

    UERadioCapabilityIDMapping = 56

    accessAndMobilityIndication = 57

    procedure_code_58_not_to_be_used = 58

    CPC_cancel = 59

    rachIndication = 60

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
