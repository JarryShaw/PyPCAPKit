# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""OSPFv3 Instance ID Address Family Values
==============================================

.. module:: pcapkit.const.ospf.v3_instance_id

This module contains the constant enumeration for **OSPFv3 Instance ID Address Family Values**,
which is automatically generated from :class:`pcapkit.vendor.ospf.v3_instance_id.V3InstanceID`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['V3InstanceID']


class V3InstanceID(EnumRegistry, IntEnum):
    """[V3InstanceID] OSPFv3 Instance ID Address Family Values"""

    #: Base IPv6 Unicast AF [:rfc:`5838`]
    Base_IPv6_Unicast_AF = 0

    #: Base IPv6 Multicast [:rfc:`5838`]
    Base_IPv6_Multicast = 32

    #: Base IPv4 Unicast AF [:rfc:`5838`]
    Base_IPv4_Unicast_AF = 64

    #: Base IPv4 Multicast [:rfc:`5838`]
    Base_IPv4_Multicast = 96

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
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> V3InstanceID:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 1 <= value <= 31:
            #: Base IPv6 Unicast AF dependent on local policy [:rfc:`5838`]
            return cls._unregistered_member(value, 'Base_IPv6_Unicast_AF_dependent_on_local_policy')
        if 33 <= value <= 63:
            #: IPv6 Multicast AFs dependent on local policy [:rfc:`5838`]
            return cls._unregistered_member(value, 'IPv6_Multicast_AFs_dependent_on_local_policy')
        if 65 <= value <= 95:
            #: IPv4 Unicast AFs dependent on local policy [:rfc:`5838`]
            return cls._unregistered_member(value, 'IPv4_Unicast_AFs_dependent_on_local_policy')
        if 97 <= value <= 127:
            #: IPv4 Multicast AFs dependent on local policy [:rfc:`5838`]
            return cls._unregistered_member(value, 'IPv4_Multicast_AFs_dependent_on_local_policy')
        if 128 <= value <= 191:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 192 <= value <= 255:
            #: Reserved for Private Use [:rfc:`6969`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
