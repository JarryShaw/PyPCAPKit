# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""XwAP protocol IE identifiers, 3GPP TS 36.463.
===================================================

.. module:: pcapkit.const.xwap.protocol_ie

This module contains the constant enumeration for **XwAP protocol IE identifiers, 3GPP TS 36.463.**,
which is automatically generated from :class:`pcapkit.vendor.xwap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] XwAP protocol IE identifiers, 3GPP TS 36.463."""

    BSSMeasurementResult_Item = 0

    BSSMeasurementResult_List = 1

    BSSToReport_Item = 2

    BSSToReport_List = 3

    Cause = 4

    CompleteFailureCauseInformation_Item = 5

    CompleteFailureCauseInformation_List = 6

    CriticalityDiagnostics = 7

    ENB_Measurement_ID = 8

    Global_ENB_ID = 9

    MeasurementFailureCause_Item = 10

    MeasurementInitiationResult_Item = 11

    MeasurementInitiationResult_List = 12

    PartialSuccessIndicator = 13

    Registration_Request = 14

    ReportCharacteristics = 15

    ReportingPeriodicity = 16

    WLANIdentifier_Item = 17

    WLANIdentifier_List = 18

    WLANIdentifiersToAdd_List = 19

    WLANIdentifiersToDelete_Item = 20

    WLANIdentifiersToDelete_List = 21

    WLANIdentifiersToModify_List = 22

    WTID = 23

    WT_Measurement_ID = 24

    ENB_UE_XwAP_ID = 25

    WT_UE_XwAP_ID = 26

    BSS_Item = 27

    E_RABs_ToBeAdded_List = 28

    E_RABs_ToBeAdded_Item = 29

    UE_Identity = 30

    WLANSecurityInfo = 31

    E_RABs_Admitted_ToBeAdded_List = 32

    E_RABs_Admitted_ToBeAdded_Item = 33

    E_RABs_NotAdmitted_List = 34

    E_RAB_Item = 35

    UE_ContextInformationWTModReq = 36

    E_RABs_ToBeAdded_ModReqItem = 37

    E_RABs_ToBeModified_ModReqItem = 38

    E_RABs_ToBeReleased_ModReqItem = 39

    E_RABs_Admitted_ToBeAdded_ModAckList = 40

    E_RABs_Admitted_ToBeAdded_ModAckItem = 41

    E_RABs_Admitted_ToBeModified_ModAckList = 42

    E_RABs_Admitted_ToBeModified_ModAckItem = 43

    E_RABs_Admitted_ToBeReleased_ModAckList = 44

    E_RABs_Admitted_ToBeReleased_ModAckItem = 45

    E_RABs_ToBeReleased_ModReqdList = 46

    E_RABs_ToBeReleased_ModReqdItem = 47

    E_RABs_ToBeReleased_List_RelReq = 48

    E_RABs_ToBeReleased_RelReqItem = 49

    E_RABs_ToBeReleased_List_RelConf = 50

    E_RABs_ToBeReleased_RelConfItem = 51

    E_RABs_Confirmed_ToBeReleased_ModReqdList = 52

    E_RABs_Confirmed_ToBeReleased_ModReqdItem = 53

    MobilitySet = 54

    ServingPLMN = 55

    E_RABs_ToBeModified_ModReqdList = 56

    E_RABs_ToBeModified_ModReqdItem = 57

    E_RABs_Confirmed_ToBeModified_ModReqdList = 58

    E_RABs_Confirmed_ToBeModified_ModReqdItem = 59

    wLANBandInformation = 60

    WLANIdentifiersToDeleteExtension_Item = 61

    WLANIdentifiersToDeleteExtension_List = 62

    TimeToWait = 63

    UE_ContextKeptIndicator = 64

    DRB_Identity = 65

    LWA_WLAN_AC = 66

    eNBNeighbour_List = 67

    eNBNeighbour_Item = 68

    LWIP_SeGWSecurityInfo = 69

    eNBGTPtunnelEndpoint = 70

    LWIP_SeGWGTPtunnelEndpoint = 71

    WLANUsage = 72

    WT_MAC_Address = 73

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
