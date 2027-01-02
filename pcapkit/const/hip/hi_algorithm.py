# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""HI Algorithm
==================

.. module:: pcapkit.const.hip.hi_algorithm

This module contains the constant enumeration for **HI Algorithm**,
which is automatically generated from :class:`pcapkit.vendor.hip.hi_algorithm.HIAlgorithm`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['HIAlgorithm']


class HIAlgorithm(EnumRegistry, IntEnum):
    """[HIAlgorithm] HI Algorithm"""

    #: RESERVED [:rfc:`7401`]
    RESERVED_0 = 0

    #: NULL-ENCRYPT [:rfc:`2410`]
    NULL_ENCRYPT = 1

    #: Unassigned
    Unassigned_2 = 2

    #: DSA [:rfc:`7401`]
    DSA = 3

    #: Unassigned
    Unassigned_4 = 4

    #: RSA [:rfc:`7401`]
    RSA = 5

    #: Unassigned
    Unassigned_6 = 6

    #: ECDSA [:rfc:`7401`]
    ECDSA = 7

    #: Unassigned
    Unassigned_8 = 8

    #: ECDSA_LOW [:rfc:`7401`]
    ECDSA_LOW = 9

    #: EdDSA [:rfc:`8032`]
    EdDSA = 13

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
    def _missing_(cls, value: int) -> HIAlgorithm:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 10 <= value <= 12:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 14 <= value <= 65535:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
