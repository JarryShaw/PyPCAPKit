NTP Timestamp
=============

.. module:: pcapkit.corekit.ntp_timestamp

:mod:`pcapkit.corekit.ntp_timestamp` holds
:class:`~pcapkit.corekit.ntp_timestamp.NTPTimestamp`, the data model of the 64-bit
NTP timestamp format [:rfc:`5905#section-6`], which
:class:`~pcapkit.protocols.application.ntp.protocol.NTP` and
:class:`~pcapkit.protocols.internet.mh.protocol.MH` both read.

.. versionadded:: 1.11.0

   :class:`NTPTimestamp` moves here from :mod:`pcapkit.protocols.internet.mh.data`
   (:issue:`2968`).

.. autoclass:: pcapkit.corekit.ntp_timestamp.NTPTimestamp
   :members:
   :show-inheritance:
