# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""M3AP protocol IE identifiers, 3GPP TS 36.444.
===================================================

.. module:: pcapkit.const.m3ap.protocol_ie

This module contains the constant enumeration for **M3AP protocol IE identifiers, 3GPP TS 36.444.**,
which is automatically generated from :class:`pcapkit.vendor.m3ap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] M3AP protocol IE identifiers, 3GPP TS 36.444."""

    MME_MBMS_M3AP_ID = 0

    MCE_MBMS_M3AP_ID = 1

    TMGI = 2

    MBMS_Session_ID = 3

    MBMS_E_RAB_QoS_Parameters = 4

    MBMS_Session_Duration = 5

    MBMS_Service_Area = 6

    TNL_Information = 7

    CriticalityDiagnostics = 8

    Cause = 9

    MBMS_Service_Area_List = 10

    MBMS_Service_Area_List_Item = 11

    TimeToWait = 12

    ResetType = 13

    MBMS_Service_associatedLogicalM3_ConnectionItem = 14

    MBMS_Service_associatedLogicalM3_ConnectionListResAck = 15

    MinimumTimeToMBMSDataTransfer = 16

    AllocationAndRetentionPriority = 17

    Global_MCE_ID = 18

    MCEname = 19

    MBMSServiceAreaList = 20

    Time_ofMBMS_DataTransfer = 21

    Time_ofMBMS_DataStop = 22

    Reestablishment = 23

    Alternative_TNL_Information = 24

    MBMS_Cell_List = 25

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
