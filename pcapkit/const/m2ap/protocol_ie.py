# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""M2AP protocol IE identifiers, 3GPP TS 36.443.
===================================================

.. module:: pcapkit.const.m2ap.protocol_ie

This module contains the constant enumeration for **M2AP protocol IE identifiers, 3GPP TS 36.443.**,
which is automatically generated from :class:`pcapkit.vendor.m2ap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] M2AP protocol IE identifiers, 3GPP TS 36.443."""

    MCE_MBMS_M2AP_ID = 0

    ENB_MBMS_M2AP_ID = 1

    TMGI = 2

    MBMS_Session_ID = 3

    MBMS_Service_Area = 6

    TNL_Information = 7

    CriticalityDiagnostics = 8

    Cause = 9

    MBSFN_Area_Configuration_List = 10

    PMCH_Configuration_List = 11

    PMCH_Configuration_Item = 12

    GlobalENB_ID = 13

    ENBname = 14

    ENB_MBMS_Configuration_data_List = 15

    ENB_MBMS_Configuration_data_Item = 16

    GlobalMCE_ID = 17

    MCEname = 18

    MCCHrelatedBCCH_ConfigPerMBSFNArea = 19

    MCCHrelatedBCCH_ConfigPerMBSFNArea_Item = 20

    TimeToWait = 21

    MBSFN_Subframe_Configuration_List = 22

    MBSFN_Subframe_Configuration_Item = 23

    Common_Subframe_Allocation_Period = 24

    MCCH_Update_Time = 25

    ENB_MBMS_Configuration_data_List_ConfigUpdate = 26

    ENB_MBMS_Configuration_data_ConfigUpdate_Item = 27

    MBMS_Service_associatedLogicalM2_ConnectionItem = 28

    MBSFN_Area_ID = 29

    ResetType = 30

    MBMS_Service_associatedLogicalM2_ConnectionListResAck = 31

    MBMS_Counting_Request_Session = 32

    MBMS_Counting_Request_Session_Item = 33

    MBMS_Counting_Result_List = 34

    MBMS_Counting_Result_Item = 35

    Modulation_Coding_Scheme2 = 36

    MCH_Scheduling_PeriodExtended = 37

    Alternative_TNL_Information = 38

    Overload_Status_Per_PMCH_List = 39

    PMCH_Overload_Status = 41

    Active_MBMS_Session_List = 42

    MBMS_Suspension_Notification_List = 43

    MBMS_Suspension_Notification_Item = 44

    SC_PTM_Information = 45

    Modification_PeriodExtended = 46

    Repetition_PeriodExtended = 47

    MCH_Scheduling_PeriodExtended2 = 48

    Subcarrier_SpacingMBMS = 49

    SubframeAllocationExtended = 50

    MCCHrelatedBCCH_ExtConfigPerMBSFNArea_Item = 51

    MCCHrelatedBCCH_ExtConfigPerMBSFNArea = 52

    SubframeAllocationFurtherExtension = 53

    AdditionalConfigParameters = 54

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
