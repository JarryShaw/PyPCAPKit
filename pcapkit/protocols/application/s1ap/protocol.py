# -*- coding: utf-8 -*-
"""S1AP - S1 Application Protocol
====================================

.. module:: pcapkit.protocols.application.s1ap.protocol

:mod:`pcapkit.protocols.application.s1ap.protocol` holds
:class:`~pcapkit.protocols.application.s1ap.protocol.S1AP`, the extractor for the
S1 Application Protocol (S1AP) of 3GPP TS 36.413, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

S1AP is the control plane between an E-UTRAN eNB and the MME of the Evolved Packet Core,
over S1. :attr:`SCTP.__proto__
<pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` dispatches PPID 18
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.S1_Application_Protocol`)
to it, and its ``S1AP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.S1AP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.const.s1ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.s1ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['S1AP']


class S1AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements S1 Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'S1AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["S1 Application Protocol"]:
        """Name of current protocol."""
        return 'S1 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["S1AP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('S1AP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.s1_control <pcapkit.const.reg.apptype.sctp.SCTP.s1_control>`,
            SCTP port 36412.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.s1_control  # type: ignore[return-value]
