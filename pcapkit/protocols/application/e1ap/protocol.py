# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""E1AP - E1 Application Protocol
====================================

.. module:: pcapkit.protocols.application.e1ap.protocol

:mod:`pcapkit.protocols.application.e1ap.protocol` holds
:class:`~pcapkit.protocols.application.e1ap.protocol.E1AP`, the extractor for the
E1 Application Protocol (E1AP) of 3GPP TS 38.463, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

E1AP is the control plane between the gNB-CU-CP and a gNB-CU-UP, over E1.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 64
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_E1_Application_Protocol`)
to it, and its ``E1AP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.E1AP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.e1ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.e1ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['E1AP']


class E1AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements E1 Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'E1AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["E1 Application Protocol"]:
        """Name of current protocol."""
        return 'E1 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["E1AP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('E1AP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.e1_interface <pcapkit.const.reg.apptype.sctp.SCTP.e1_interface>`,
            SCTP port 38462.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.e1_interface  # type: ignore[return-value]
