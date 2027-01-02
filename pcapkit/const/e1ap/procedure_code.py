# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""E1AP elementary procedure codes, 3GPP TS 38.463.
======================================================

.. module:: pcapkit.const.e1ap.procedure_code

This module contains the constant enumeration for **E1AP elementary procedure codes, 3GPP TS 38.463.**,
which is automatically generated from :class:`pcapkit.vendor.e1ap.procedure_code.ProcedureCode`.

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
    """[ProcedureCode] E1AP elementary procedure codes, 3GPP TS 38.463."""

    reset = 0

    errorIndication = 1

    privateMessage = 2

    gNB_CU_UP_E1Setup = 3

    gNB_CU_CP_E1Setup = 4

    gNB_CU_UP_ConfigurationUpdate = 5

    gNB_CU_CP_ConfigurationUpdate = 6

    e1Release = 7

    bearerContextSetup = 8

    bearerContextModification = 9

    bearerContextModificationRequired = 10

    bearerContextRelease = 11

    bearerContextReleaseRequest = 12

    bearerContextInactivityNotification = 13

    dLDataNotification = 14

    dataUsageReport = 15

    gNB_CU_UP_CounterCheck = 16

    gNB_CU_UP_StatusIndication = 17

    uLDataNotification = 18

    mRDC_DataUsageReport = 19

    TraceStart = 20

    DeactivateTrace = 21

    resourceStatusReportingInitiation = 22

    resourceStatusReporting = 23

    iAB_UPTNLAddressUpdate = 24

    CellTrafficTrace = 25

    earlyForwardingSNTransfer = 26

    gNB_CU_CPMeasurementResultsInformation = 27

    iABPSKNotification = 28

    BCBearerContextSetup = 29

    BCBearerContextModification = 30

    BCBearerContextModificationRequired = 31

    BCBearerContextRelease = 32

    BCBearerContextReleaseRequest = 33

    MCBearerContextSetup = 34

    MCBearerContextModification = 35

    MCBearerContextModificationRequired = 36

    MCBearerContextRelease = 37

    MCBearerContextReleaseRequest = 38

    MCBearerNotification = 39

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
