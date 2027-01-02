# -*- coding: utf-8 -*-
"""NTP Timestamp
===================

.. module:: pcapkit.corekit.ntp_timestamp

:mod:`pcapkit.corekit.ntp_timestamp` holds
:class:`~pcapkit.corekit.ntp_timestamp.NTPTimestamp`, the data model of the 64-bit
NTP timestamp format [:rfc:`5905#section-6`], which the Network Time Protocol and
the Mobility Header both read.

.. versionadded:: 1.11.0

   :class:`NTPTimestamp` moves here from :mod:`pcapkit.protocols.internet.mh.data`
   (:issue:`2968`).

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final

__all__ = ['NTPTimestamp']


@info_final
class NTPTimestamp(Info):
    """Data model for the NTP timestamp format, 32 bits of seconds and 32 bits of
    fraction [:rfc:`5905#section-6`, :rfc:`1305#section-3.1`].

    .. versionchanged:: 1.5.0

       An :class:`~pcapkit.corekit.infoclass.Info` data model rather than a named
       tuple (:issue:`1886`). This breaks 1.4.x code that treats it as a tuple: it
       no longer indexes, unpacks, hashes, orders, compares equal to a
       :obj:`tuple`, or has ``_replace`` and ``_asdict``. :attr:`seconds` and
       :attr:`fraction` read as before, and it still pickles. The dumpers write it
       keyed by field, as ``{"seconds": ..., "fraction": ...}``, where they wrote
       ``{"type": "NTPTimestamp", "value": [...]}``.

    .. versionchanged:: 1.11.0

       Moved from :mod:`pcapkit.protocols.internet.mh.data`, with no alias there,
       and an :class:`~pcapkit.corekit.infoclass.Info` rather than a
       :class:`~pcapkit.protocols.data.Data` (:issue:`2968`). A pickle written by
       an earlier release names the old path, so it no longer loads.

    """

    #: Seconds since 1 January 1900, 0 h UTC, in the current era.
    seconds: int
    #: Fraction of a second, in units of 2\ :sup:`-32` second.
    fraction: int

    if TYPE_CHECKING:
        def __init__(self, seconds: int, fraction: int) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
