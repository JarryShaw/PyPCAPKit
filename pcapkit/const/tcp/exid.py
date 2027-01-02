# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""TCP Experimental Option Experiment Identifiers
====================================================

.. module:: pcapkit.const.tcp.exid

This module contains the constant enumeration for **TCP Experimental Option Experiment Identifiers**,
which is automatically generated from :class:`pcapkit.vendor.tcp.exid.ExID`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExID']


class ExID(EnumRegistry, IntEnum):
    """[ExID] TCP Experimental Option Experiment Identifiers [:rfc:`6994`]"""

    #: TCP ACK Rate Request [draft-gomez-tcpm-ack-rate-request-02]
    TCP_ACK_Rate_Request = 0x00AC

    #: Bidirectional Traceroute [Kevin Vermeulen]
    Bidirectional_Traceroute = 0x00BD

    #: SIO LOCAL-ID [draft-cmcc-tcp-sro-03]
    SIO_LOCAL_ID = 0x00D1

    #: SIO PEER-ID [draft-cmcc-tcp-sro-03]
    SIO_PEER_ID = 0x00D2

    #: HOST_ID [:rfc:`7974`]
    HOST_ID = 0x0348

    #: Autonomous System Compensation [draft-donnerhacke-linktax-02]
    Autonomous_System_Compensation = 0x0A0D

    #: TCP Capability Option [draft-boucadair-tcpm-capability-option-00]
    TCP_Capability_Option = 0x0CA0

    #: Extended Data Offset [draft-ietf-tcpm-tcp-edo-00]
    Extended_Data_Offset = 0x0ED0

    #: TCP-ENO [:rfc:`8547`]
    TCP_ENO = 0x454E

    #: Service Number [draft-touch-tcpm-sno-00]
    Service_Number = 0x5323

    #: SCONE-TCP [draft-eddy-tcpm-scone-01]
    SCONE_TCP = 0x6F7D

    #: Timestamp Interval [draft-trammell-tcpm-timestamp-interval-00]
    Timestamp_Interval = 0x75ECFFEE

    #: AccECN Experimental Option - Order 0 (current and new implementations SHOULD
    #: use option kind 172) [:rfc:`9768`]
    AccECN_Experimental_Option_Order_0 = 0xACC0

    #: AccECN Experimental Option - Order 1 (current and new implementations SHOULD
    #: use option kind 174) [:rfc:`9768`]
    AccECN_Experimental_Option_Order_1 = 0xACC1

    #: AccECN Experimental Option (current and new implementations SHOULD use
    #: option kinds 172 or 174) [:rfc:`9768`]
    AccECN_Experimental_Option = 0xACCE

    #: Shared Memory Communications over RMDA protocol [:rfc:`7609`]
    Shared_Memory_Communications_over_RMDA_protocol = 0xE2D4C3D9

    #: Fast Open (current and new implementations SHOULD use option 34)
    #: [:rfc:`7413`]
    Fast_Open = 0xF989

    #: Low Latency [draft-wang-tcpm-low-latency-opt-00]
    Low_Latency = 0xF990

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ExID:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFFFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
