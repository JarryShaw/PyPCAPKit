# -*- coding: utf-8 -*-
"""X2AP - X2 Application Protocol
====================================

.. module:: pcapkit.protocols.application.x2ap.protocol

:mod:`pcapkit.protocols.application.x2ap.protocol` holds
:class:`~pcapkit.protocols.application.x2ap.protocol.X2AP`, the extractor for the
X2 Application Protocol (X2AP) of 3GPP TS 36.423, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

X2AP is the control plane between two E-UTRAN eNBs, or an eNB and an en-gNB, over X2.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 27
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.X2AP`)
to it, and its ``X2AP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.X2AP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.const.x2ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.x2ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['X2AP']


class X2AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements X2 Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'X2AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["X2 Application Protocol"]:
        """Name of current protocol."""
        return 'X2 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["X2AP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('X2AP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.x2_control <pcapkit.const.reg.apptype.sctp.SCTP.x2_control>`,
            SCTP port 36422.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.x2_control  # type: ignore[return-value]
