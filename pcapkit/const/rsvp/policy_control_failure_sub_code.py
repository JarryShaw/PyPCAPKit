# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 2 Policy Control Failure
===============================================

.. module:: pcapkit.const.rsvp.policy_control_failure_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 2 Policy Control Failure**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['PolicyControlFailureSubCode']


class PolicyControlFailureSubCode(EnumRegistry, IntEnum):
    """[PolicyControlFailureSubCode] RSVP Sub-Codes - 2 Policy Control Failure"""

    #: Information reporting [:rfc:`2750`]
    Information_reporting = 0

    #: Warning [:rfc:`2750`]
    Warning = 1

    #: Reason unknown [:rfc:`2750`]
    Reason_unknown = 2

    #: Generic Policy Rejection [:rfc:`2750`]
    Generic_Policy_Rejection = 3

    #: Quota or Accounting violation [:rfc:`2750`]
    Quota_or_Accounting_violation = 4

    #: Flow was preempted [:rfc:`2750`]
    Flow_was_preempted = 5

    #: Previously installed policy expired    (not refreshed) [:rfc:`2750`]
    Previously_installed_policy_expired = 6

    #: Previous policy data was replaced &    caused rejection [:rfc:`2750`]
    Previous_policy_data_was_replaced_caused_rejection = 7

    #: Policies could not be merged           (multicast) [:rfc:`2750`]
    Policies_could_not_be_merged = 8

    #: PDP down or non functioning [:rfc:`2750`]
    PDP_down_or_non_functioning = 9

    #: Third Party Server (e.g., Kerberos)    unavailable [:rfc:`2750`]
    Third_Party_Server_unavailable = 10

    #: POLICY_DATA object has bad syntax [:rfc:`2750`]
    POLICY_DATA_object_has_bad_syntax = 11

    #: POLICY_DATA object failed Integrity    Check [:rfc:`2750`]
    POLICY_DATA_object_failed_Integrity_Check = 12

    #: POLICY_ELEMENT object has bad syntax [:rfc:`2750`]
    POLICY_ELEMENT_object_has_bad_syntax = 13

    #: Mandatory PE Missing (Empty PE is in   the PD object) [:rfc:`2750`]
    Mandatory_PE_Missing_Empty_PE_is_in_the_PD_object = 14

    #: PEP Out of resources to handle         policies. [:rfc:`2750`]
    PEP_Out_of_resources_to_handle_policies = 15

    #: PDP encountered bad RSVP objects or    syntax [:rfc:`2750`]
    PDP_encountered_bad_RSVP_objects_or_syntax = 16

    #: Service type was rejected [:rfc:`2750`]
    Service_type_was_rejected = 17

    #: Reservation Style was rejected [:rfc:`2750`]
    Reservation_Style_was_rejected = 18

    #: FlowSpec was rejected (too large) [:rfc:`2750`]
    FlowSpec_was_rejected = 19

    #: Hard Pre-empted [:rfc:`4872`]
    Hard_Pre_empted = 20

    #: SRLG Recording Rejected [:rfc:`8001`]
    SRLG_Recording_Rejected = 21

    #: Unauthorized sender [:rfc:`3476`]
    Unauthorized_sender = 100

    #: Unauthorized receiver [:rfc:`3476`]
    Unauthorized_receiver = 101

    #: ERR_PARTIAL_PREEMPT [:rfc:`4495`]
    ERR_PARTIAL_PREEMPT = 102

    #: Inter-domain policy failure [:rfc:`5151`]
    Inter_domain_policy_failure = 103

    #: Inter-domain explicit route rejected [:rfc:`5151`]
    Inter_domain_explicit_route_rejected = 104

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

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
    def _missing_(cls, value: int) -> PolicyControlFailureSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 22 <= value <= 99:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return cls._unregistered_member(value, 'Unassigned')
