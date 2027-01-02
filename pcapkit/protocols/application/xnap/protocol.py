# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""XnAP - Xn Application Protocol
====================================

.. module:: pcapkit.protocols.application.xnap.protocol

:mod:`pcapkit.protocols.application.xnap.protocol` holds
:class:`~pcapkit.protocols.application.xnap.protocol.XnAP`, the extractor for the
Xn Application Protocol (XnAP) of 3GPP TS 38.423, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

XnAP is the control plane between two NG-RAN nodes, over Xn. :attr:`SCTP.__proto__
<pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` dispatches PPID 61
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_Xn_Application_Protocol`)
to it, and its ``XnAP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.XnAP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.const.xnap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.xnap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['XnAP']


class XnAP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements Xn Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'XnAP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["Xn Application Protocol"]:
        """Name of current protocol."""
        return 'Xn Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["XnAP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('XnAP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.xn_control <pcapkit.const.reg.apptype.sctp.SCTP.xn_control>`,
            SCTP port 38422.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.xn_control  # type: ignore[return-value]
