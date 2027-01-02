# -*- coding: utf-8 -*-
"""M3AP - M3 Application Protocol
====================================

.. module:: pcapkit.protocols.application.m3ap.protocol

:mod:`pcapkit.protocols.application.m3ap.protocol` holds
:class:`~pcapkit.protocols.application.m3ap.protocol.M3AP`, the extractor for the
M3 Application Protocol (M3AP) of 3GPP TS 36.444, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

M3AP is the MBMS control plane between the MCE and the MME, over M3.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 44
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_M3AP`)
to it, and its ``M3AP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.M3AP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.m3ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.m3ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['M3AP']


class M3AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements M3 Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'M3AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["M3 Application Protocol"]:
        """Name of current protocol."""
        return 'M3 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["M3AP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('M3AP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.m3ap <pcapkit.const.reg.apptype.sctp.SCTP.m3ap>`,
            SCTP port 36444.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.m3ap  # type: ignore[return-value]
