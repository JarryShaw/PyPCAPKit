# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""NBAP elementary procedure codes, 3GPP TS 25.433.
======================================================

.. module:: pcapkit.const.nbap.procedure_code

This module contains the constant enumeration for **NBAP elementary procedure codes, 3GPP TS 25.433.**,
which is automatically generated from :class:`pcapkit.vendor.nbap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] NBAP elementary procedure codes, 3GPP TS 25.433."""

    audit = 0

    auditRequired = 1

    blockResource = 2

    cellDeletion = 3

    cellReconfiguration = 4

    cellSetup = 5

    commonMeasurementFailure = 6

    commonMeasurementInitiation = 7

    commonMeasurementReport = 8

    commonMeasurementTermination = 9

    commonTransportChannelDelete = 10

    commonTransportChannelReconfigure = 11

    commonTransportChannelSetup = 12

    reset = 13

    compressedModeCommand = 14

    dedicatedMeasurementFailure = 16

    dedicatedMeasurementInitiation = 17

    dedicatedMeasurementReport = 18

    dedicatedMeasurementTermination = 19

    downlinkPowerControl = 20

    errorIndicationForDedicated = 21

    privateMessageForDedicated = 22

    radioLinkAddition = 23

    radioLinkDeletion = 24

    radioLinkFailure = 25

    radioLinkRestoration = 26

    radioLinkSetup = 27

    resourceStatusIndication = 28

    synchronisedRadioLinkReconfigurationCancellation = 29

    synchronisedRadioLinkReconfigurationCommit = 30

    synchronisedRadioLinkReconfigurationPreparation = 31

    systemInformationUpdate = 32

    unblockResource = 33

    unSynchronisedRadioLinkReconfiguration = 34

    errorIndicationForCommon = 35

    privateMessageForCommon = 36

    physicalSharedChannelReconfiguration = 37

    downlinkPowerTimeslotControl = 38

    radioLinkPreemption = 39

    informationExchangeFailure = 40

    informationExchangeInitiation = 41

    informationExchangeTermination = 42

    informationReporting = 43

    cellSynchronisationAdjustment = 44

    cellSynchronisationInitiation = 45

    cellSynchronisationReconfiguration = 46

    cellSynchronisationReporting = 47

    cellSynchronisationTermination = 48

    cellSynchronisationFailure = 49

    BearerRearrangement = 50

    radioLinkActivation = 51

    radioLinkParameterUpdate = 52

    mBMSNotificationUpdate = 53

    uEStatusUpdate = 54

    secondaryULFrequencyReporting = 55

    secondaryULFrequencyUpdate = 56

    uEStatusUpdateConfirmation = 57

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
