# -*- coding: utf-8 -*-
"""M2AP - M2 Application Protocol
====================================

.. module:: pcapkit.protocols.application.m2ap.protocol

:mod:`pcapkit.protocols.application.m2ap.protocol` holds
:class:`~pcapkit.protocols.application.m2ap.protocol.M2AP`, the extractor for the
M2 Application Protocol (M2AP) of 3GPP TS 36.443, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

M2AP is the MBMS control plane between an eNB and the MCE, over M2.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 43
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_M2AP`)
to it, and its ``M2AP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.M2AP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.m2ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.m2ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['M2AP']


class M2AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements M2 Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'M2AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["M2 Application Protocol"]:
        """Name of current protocol."""
        return 'M2 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["M2AP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('M2AP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.m2ap <pcapkit.const.reg.apptype.sctp.SCTP.m2ap>`,
            SCTP port 36443.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.m2ap  # type: ignore[return-value]
