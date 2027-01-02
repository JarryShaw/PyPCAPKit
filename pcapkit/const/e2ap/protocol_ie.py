# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""E2AP protocol IE identifiers, O-RAN.WG3.E2AP.
===================================================

.. module:: pcapkit.const.e2ap.protocol_ie

This module contains the constant enumeration for **E2AP protocol IE identifiers, O-RAN.WG3.E2AP.**,
which is automatically generated from :class:`pcapkit.vendor.e2ap.protocol_ie.ProtocolIE`.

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
    """[ProtocolIE] E2AP protocol IE identifiers, O-RAN.WG3.E2AP."""

    Cause = 1

    CriticalityDiagnostics = 2

    GlobalE2node_ID = 3

    GlobalRIC_ID = 4

    RANfunctionID = 5

    RANfunctionID_Item = 6

    RANfunctionIEcause_Item = 7

    RANfunction_Item = 8

    RANfunctionsAccepted = 9

    RANfunctionsAdded = 10

    RANfunctionsDeleted = 11

    RANfunctionsModified = 12

    RANfunctionsRejected = 13

    RICaction_Admitted_Item = 14

    RICactionID = 15

    RICaction_NotAdmitted_Item = 16

    RICactions_Admitted = 17

    RICactions_NotAdmitted = 18

    RICaction_ToBeSetup_Item = 19

    RICcallProcessID = 20

    RICcontrolAckRequest = 21

    RICcontrolHeader = 22

    RICcontrolMessage = 23

    RICcontrolStatus = 24

    RICindicationHeader = 25

    RICindicationMessage = 26

    RICindicationSN = 27

    RICindicationType = 28

    RICrequestID = 29

    RICsubscriptionDetails = 30

    TimeToWait = 31

    RICcontrolOutcome = 32

    E2nodeComponentConfigUpdate = 33

    E2nodeComponentConfigUpdate_Item = 34

    E2nodeComponentConfigUpdateAck = 35

    E2nodeComponentConfigUpdateAck_Item = 36

    E2connectionSetup = 39

    E2connectionSetupFailed = 40

    E2connectionSetupFailed_Item = 41

    E2connectionFailed_Item = 42

    E2connectionUpdate_Item = 43

    E2connectionUpdateAdd = 44

    E2connectionUpdateModify = 45

    E2connectionUpdateRemove = 46

    E2connectionUpdateRemove_Item = 47

    TNLinformation = 48

    TransactionID = 49

    E2nodeComponentConfigAddition = 50

    E2nodeComponentConfigAddition_Item = 51

    E2nodeComponentConfigAdditionAck = 52

    E2nodeComponentConfigAdditionAck_Item = 53

    E2nodeComponentConfigRemoval = 54

    E2nodeComponentConfigRemoval_Item = 55

    E2nodeComponentConfigRemovalAck = 56

    E2nodeComponentConfigRemovalAck_Item = 57

    E2nodeTNLassociationRemoval = 58

    E2nodeTNLassociationRemoval_Item = 59

    RICsubscriptionToBeRemoved = 60

    RICsubscription_withCause_Item = 61

    RICsubscriptionStartTime = 62

    RICsubscriptionEndTime = 63

    RICeventTriggerDefinitionToBeModified = 64

    RICactionsToBeRemovedForModification_List = 65

    RICaction_ToBeRemovedForModification_Item = 66

    RICactionsToBeModifiedForModification_List = 67

    RICaction_ToBeModifiedForModification_Item = 68

    RICactionsToBeAddedForModification_List = 69

    RICaction_ToBeAddedForModification_Item = 70

    RICactionsRemovedForModification_List = 71

    RICaction_RemovedForModification_Item = 72

    RICactionsFailedToBeRemovedForModification_List = 73

    RICaction_FailedToBeRemovedForModification_Item = 74

    RICactionsModifiedForModification_List = 75

    RICaction_ModifiedForModification_Item = 76

    RICactionsFailedToBeModifiedForModification_List = 77

    RICaction_FailedToBeModifiedForModification_Item = 78

    RICactionsAddedForModification_List = 79

    RICaction_AddedForModification_Item = 80

    RICactionsFailedToBeAddedForModification_List = 81

    RICaction_FailedToBeAddedForModification_Item = 82

    RICactionsRequiredToBeModified_List = 83

    RICaction_RequiredToBeModified_Item = 84

    RICactionsRequiredToBeRemoved_List = 85

    RICaction_RequiredToBeRemoved_Item = 86

    RICactionsConfirmedForModification_List = 87

    RICaction_ConfirmedForModification_Item = 88

    RICactionsRefusedToBeModified_List = 89

    RICaction_RefusedToBeModified_Item = 90

    RICactionsConfirmedForRemoval_List = 91

    RICaction_ConfirmedForRemoval_Item = 92

    RICactionsRefusedToBeRemoved_List = 93

    RICaction_RefusedToBeRemoved_Item = 94

    RICqueryHeader = 95

    RICqueryDefinition = 96

    RICqueryOutcome = 97

    RICsubscriptionAuditFlag = 98

    RICsubscriptionAuditList = 99

    RICsubscriptionAudit_Item = 100

    RICsubscriptionAuditAction_Item = 101

    RICsubscriptionAuditConfirmedList = 102

    RICsubscriptionAuditMissingList = 103

    RICsubscriptionAuditUnkownList = 104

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
