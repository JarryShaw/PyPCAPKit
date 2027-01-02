# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""NTP Reference Identifier Codes
====================================

.. module:: pcapkit.const.ntp.reference_id

This module contains the constant enumeration for **NTP Reference Identifier Codes**,
which is automatically generated from :class:`pcapkit.vendor.ntp.reference_id.ReferenceID`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import StrEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ReferenceID']


class ReferenceID(EnumRegistry, StrEnum):
    """[ReferenceID] NTP Reference Identifier Codes"""

    #: Geosynchronous Orbit Environment Satellite [:rfc:`5905`]
    GOES = 'GOES'

    #: Global Position System [:rfc:`5905`]
    GPS = 'GPS'

    #: Galileo Positioning System [:rfc:`5905`]
    GAL = 'GAL'

    #: Generic pulse-per-second [:rfc:`5905`]
    PPS = 'PPS'

    #: Inter-Range Instrumentation Group [:rfc:`5905`]
    IRIG = 'IRIG'

    #: LF Radio WWVB Ft. Collins, CO 60 kHz [:rfc:`5905`]
    WWVB = 'WWVB'

    #: LF Radio DCF77 Mainflingen, DE 77.5 kHz [:rfc:`5905`]
    DCF = 'DCF'

    #: LF Radio HBG Prangins, HB 75 kHz [:rfc:`5905`]
    HBG = 'HBG'

    #: LF Radio MSF Anthorn, UK 60 kHz [:rfc:`5905`]
    MSF = 'MSF'

    #: LF Radio JJY Fukushima, JP 40 kHz, Saga, JP 60 kHz [:rfc:`5905`]
    JJY = 'JJY'

    #: MF Radio LORAN C station, 100 kHz [:rfc:`5905`]
    LORC = 'LORC'

    #: MF Radio Allouis, FR 162 kHz [:rfc:`5905`]
    TDF = 'TDF'

    #: HF Radio CHU Ottawa, Ontario [:rfc:`5905`]
    CHU = 'CHU'

    #: HF Radio WWV Ft. Collins, CO [:rfc:`5905`]
    WWV = 'WWV'

    #: HF Radio WWVH Kauai, HI [:rfc:`5905`]
    WWVH = 'WWVH'

    #: NIST telephone modem [:rfc:`5905`]
    NIST = 'NIST'

    #: NIST telephone modem [:rfc:`5905`]
    ACTS = 'ACTS'

    #: USNO telephone modem [:rfc:`5905`]
    USNO = 'USNO'

    #: European telephone modem [:rfc:`5905`]
    PTB = 'PTB'

    #: UTC(DFM) [DFM AS][Jürgen Appel]
    DFM = 'DFM'

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is an identifier, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not one to four printable ASCII
                characters, the four octets of the field without their padding
                (:rfc:`5905#section-7.3`, :rfc:`9748#section-4`).

        """
        if not (isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isprintable()):
            raise EnumValueError(f'{value!r} is not a valid {cls.__name__}')

    @classmethod
    def _missing_(cls, value: str) -> ReferenceID:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item. An identifier the registry does not
                list resolves to an unregistered member named after it
                (:issue:`860`).

        """
        if not (isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isprintable()):
            raise ValueError(f'{value!r} is not a valid {cls.__name__}')
        return cls._unregistered_member(value, value)
