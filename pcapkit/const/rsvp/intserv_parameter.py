# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Integrated Services Parameter Names
=========================================

.. module:: pcapkit.const.rsvp.intserv_parameter

This module contains the constant enumeration for **Integrated Services Parameter Names**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.intserv_parameter.IntServParameter`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['IntServParameter']


class IntServParameter(EnumRegistry, IntEnum):
    """[IntServParameter] Integrated Services Parameter Names"""

    #: (Unused to allow the direct mapping of         parameter names to MIB object
    #: names) [:rfc:`2216`]
    Unused = 0

    #: NON-IS_HOP flag (local) [:rfc:`2215`]
    NON_IS_HOP_flag_local = 1

    #: NON-IS_HOP flag (composed) [:rfc:`2215`]
    NON_IS_HOP_flag_composed = 2

    #: NUMBER_OF_IS_HOPS (local) [:rfc:`2215`]
    NUMBER_OF_IS_HOPS_local = 3

    #: NUMBER_OF_IS_HOPS (composed) [:rfc:`2215`]
    NUMBER_OF_IS_HOPS_composed = 4

    #: AVAILABLE_PATH_BANDWIDTH (local) [:rfc:`2215`]
    AVAILABLE_PATH_BANDWIDTH_local = 5

    #: AVAILABLE_PATH_BANDWIDTH (composed) [:rfc:`2215`]
    AVAILABLE_PATH_BANDWIDTH_composed = 6

    #: MINIMUM_PATH_LATENCY (local) [:rfc:`2215`]
    MINIMUM_PATH_LATENCY_local = 7

    #: MINIMUM_PATH_LATENCY (composed) [:rfc:`2215`]
    MINIMUM_PATH_LATENCY_composed = 8

    #: PATH_MTU (local) [:rfc:`2215`]
    PATH_MTU_local = 9

    #: PATH_MTU (composed) [:rfc:`2215`]
    PATH_MTU_composed = 10

    #: Compression Hint [:rfc:`3006`]
    Compression_Hint = 126

    #: TOKEN_BUCKET_TSPEC [:rfc:`2215`]
    TOKEN_BUCKET_TSPEC = 127

    #: Reserved for future expansion [:rfc:`2216`]
    Reserved_for_future_expansion = 255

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
    def _missing_(cls, value: int) -> IntServParameter:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 11 <= value <= 125:
            #: Reserved for assignment to parameters with a   common, shared meaning across
            #: all services [:rfc:`2215`]
            return cls._unregistered_member(value, 'Reserved_for_assignment_to_parameters_with_a_common_shared_meaning_across_all_services')
        if 128 <= value <= 254:
            #: Unassigned [:rfc:`2216`]
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
