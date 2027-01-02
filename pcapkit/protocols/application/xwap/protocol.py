# -*- coding: utf-8 -*-
"""XwAP - Xw Application Protocol
====================================

.. module:: pcapkit.protocols.application.xwap.protocol

:mod:`pcapkit.protocols.application.xwap.protocol` holds
:class:`~pcapkit.protocols.application.xwap.protocol.XwAP`, the extractor for the
Xw Application Protocol (XwAP) of 3GPP TS 36.463, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

XwAP is the control plane between an eNB and a WLAN termination, over Xw.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 58
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_XwAP`)
to it, and its ``XwAP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.XwAP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.const.xwap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.xwap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['XwAP']


class XwAP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements Xw Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'XwAP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["Xw Application Protocol"]:
        """Name of current protocol."""
        return 'Xw Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["XwAP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('XwAP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.xw_control <pcapkit.const.reg.apptype.sctp.SCTP.xw_control>`,
            SCTP port 36462.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.xw_control  # type: ignore[return-value]
