# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP CCP Configuration Option Types
========================================

.. module:: pcapkit.const.ppp.ccp_option

This module contains the constant enumeration for **PPP CCP Configuration Option Types**,
which is automatically generated from :class:`pcapkit.vendor.ppp.ccp_option.CCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['CCPOption']


class CCPOption(EnumRegistry, IntEnum):
    """[CCPOption] PPP CCP Configuration Option Types"""

    #: OUI [:rfc:`1962`]
    OUI = 0

    #: Predictor type 1 [:rfc:`1962`]
    Predictor_type_1 = 1

    #: Predictor type 2 [:rfc:`1962`]
    Predictor_type_2 = 2

    #: Puddle Jumper [:rfc:`1962`]
    Puddle_Jumper = 3

    #: Hewlett-Packard PPC [:rfc:`1962`]
    Hewlett_Packard_PPC = 16

    #: Stac Electronics LZS [:rfc:`1974`]
    Stac_Electronics_LZS = 17

    #: Microsoft PPC [:rfc:`2118`]
    Microsoft_PPC = 18

    #: Gandalf FZA [:rfc:`1993`]
    Gandalf_FZA = 19

    #: V.42bis compression [:rfc:`1962`]
    V_42bis_compression = 20

    #: BSD Compress [:rfc:`1977`]
    BSD_Compress = 21

    #: Unassigned
    Unassigned_22 = 22

    #: LZS-DCP [:rfc:`1967`]
    LZS_DCP = 23

    #: MVRCA (Magnalink) [:rfc:`1975`]
    MVRCA = 24

    #: Unassigned
    Unassigned_25 = 25

    #: Deflate [:rfc:`1979`]
    Deflate = 26

    #: V.44/LZJH Compression Protocol [Jeff Heath]
    V_44_LZJH_Compression_Protocol = 27

    #: Reserved [:rfc:`1962`]
    Reserved_255 = 255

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
    def _missing_(cls, value: int) -> CCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 4 <= value <= 15:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 28 <= value <= 254:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
