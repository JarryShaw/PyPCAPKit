# -*- coding: utf-8 -*-
"""RNA - RNSAP User Adaption
===============================

.. module:: pcapkit.protocols.application.rna.protocol

:mod:`pcapkit.protocols.application.rna.protocol` holds
:class:`~pcapkit.protocols.application.rna.protocol.RNA`, the extractor for the
RNSAP User Adaption (RNA) of 3GPP TS 25.471, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

RNA carries RNSAP messages between two Home Node Bs, or a Home Node B and its gateway,
over Iurh. :attr:`SCTP.__proto__
<pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` dispatches PPID 42
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_RNA`)
to it, and its ``RNA-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.RNA``, as the
family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.const.rna.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.rna.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['RNA']


class RNA(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements RNSAP User Adaption."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'RNA'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["RNSAP User Adaption"]:
        """Name of current protocol."""
        return 'RNSAP User Adaption'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["RNA"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('RNA',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.rna <pcapkit.const.reg.apptype.sctp.SCTP.rna>`,
            SCTP port 25471.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.rna  # type: ignore[return-value]
