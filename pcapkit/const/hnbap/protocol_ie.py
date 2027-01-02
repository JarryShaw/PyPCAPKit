# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""HNBAP protocol IE identifiers, 3GPP TS 25.469.
====================================================

.. module:: pcapkit.const.hnbap.protocol_ie

This module contains the constant enumeration for **HNBAP protocol IE identifiers, 3GPP TS 25.469.**,
which is automatically generated from :class:`pcapkit.vendor.hnbap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] HNBAP protocol IE identifiers, 3GPP TS 25.469."""

    Cause = 1

    CriticalityDiagnostics = 2

    HNB_Identity = 3

    Context_ID = 4

    UE_Identity = 5

    LAC = 6

    RAC = 7

    HNB_Location_Information = 8

    PLMNidentity = 9

    SAC = 10

    CellIdentity = 11

    Registration_Cause = 12

    UE_Capabilities = 13

    RNC_ID = 14

    CSG_ID = 15

    BackoffTimer = 16

    HNB_Internet_Information = 17

    HNB_Cell_Access_Mode = 18

    MuxPortNumber = 19

    Service_Area_For_Broadcast = 20

    CSGMembershipStatus = 21

    RABList = 22

    HNBConfigInfo = 23

    AccessResult = 25

    Update_cause = 26

    NeighbourInfoList = 27

    NeighbourInfoRequestList = 28

    Iurh_Signalling_TNL_Address = 29

    PSC = 30

    HNB_Cell_Identifier = 31

    Tunnel_Information = 41

    CELL_FACHMobilitySupport = 42

    S_RNTIPrefix = 43

    URAIdentity = 44

    NeighbourIdentity = 45

    HNBCapacity = 46

    NeighbourCellIdentityList = 47

    AdditionalNeighbourInfoList = 48

    U_RNTI = 49

    UnknownU_RNTIIndication = 50

    HNB_GWResponse = 51

    URAIdentityList = 52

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
