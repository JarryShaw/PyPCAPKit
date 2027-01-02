# -*- coding: utf-8 -*-
"""SABP - Service Area Broadcast Protocol
============================================

.. module:: pcapkit.protocols.application.sabp.protocol

:mod:`pcapkit.protocols.application.sabp.protocol` holds
:class:`~pcapkit.protocols.application.sabp.protocol.SABP`, the extractor for the
Service Area Broadcast Protocol (SABP) of 3GPP TS 25.419, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

SABP carries cell broadcast messages between the cell broadcast centre and an RNC, over
Iu-BC. :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 31
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.Service_Area_Broadcast_Protocol`)
to it, and its ``SABP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.SABP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype.tcp import TCP as Enum_TCP
from pcapkit.const.sabp.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.sabp.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['SABP']


class SABP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements Service Area Broadcast Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'SABP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["Service Area Broadcast Protocol"]:
        """Name of current protocol."""
        return 'Service Area Broadcast Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["SABP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('SABP',)

    @classmethod
    def index_member(cls) -> Enum_TCP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`TCP.sabp_signal <pcapkit.const.reg.apptype.tcp.TCP.sabp_signal>`,
            TCP port 3452.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_TCP.sabp_signal  # type: ignore[return-value]
