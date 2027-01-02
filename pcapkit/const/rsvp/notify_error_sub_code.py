# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 25 Notify Error
======================================

.. module:: pcapkit.const.rsvp.notify_error_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 25 Notify Error**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.notify_error_sub_code.NotifyErrorSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['NotifyErrorSubCode']


class NotifyErrorSubCode(EnumRegistry, IntEnum):
    """[NotifyErrorSubCode] RSVP Sub-Codes - 25 Notify Error"""

    #: RRO too large for MTU [:rfc:`3209`]
    RRO_too_large_for_MTU = 1

    #: RRO Notification [:rfc:`3209`]
    RRO_Notification = 2

    #: Tunnel locally repaired [:rfc:`3209`]
    Tunnel_locally_repaired = 3

    #: Control Channel Active State [:rfc:`3473`]
    Control_Channel_Active_State = 4

    #: Control Channel Degraded State [:rfc:`3473`]
    Control_Channel_Degraded_State = 5

    #: Preferable path exists [:rfc:`4736`]
    Preferable_path_exists = 6

    #: Local link maintenance required [:rfc:`4736`]
    Local_link_maintenance_required = 7

    #: Local node maintenance required [:rfc:`4736`]
    Local_node_maintenance_required = 8

    #: LSP Failure [:rfc:`4872`]
    LSP_Failure = 9

    #: LSP Recovered [:rfc:`4872`]
    LSP_Recovered = 10

    #: LSP Locally Failed [:rfc:`4872`]
    LSP_Locally_Failed = 11

    #: No OOB mapping received [:rfc:`6511`]
    No_OOB_mapping_received = 12

    #: Preferable P2MP-TE Tree Exists [:rfc:`8149`]
    Preferable_P2MP_TE_Tree_Exists = 13

    #: Route of XRO LSP identifier unknown [:rfc:`8390`]
    Route_of_XRO_LSP_identifier_unknown = 14

    #: Failed to satisfy Exclude Route [:rfc:`8390`]
    Failed_to_satisfy_Exclude_Route = 15

    #: Compliant path exists [:rfc:`8390`]
    Compliant_path_exists = 16

    #: Shared resources unavailable [:rfc:`9270`]
    Shared_resources_unavailable = 17

    #: Shared resources available [:rfc:`9270`]
    Shared_resources_available = 18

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
    def _missing_(cls, value: int) -> NotifyErrorSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
