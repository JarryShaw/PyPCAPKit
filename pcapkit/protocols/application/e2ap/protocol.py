# -*- coding: utf-8 -*-
"""E2AP - E2 Application Protocol
====================================

.. module:: pcapkit.protocols.application.e2ap.protocol

:mod:`pcapkit.protocols.application.e2ap.protocol` holds
:class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`, the extractor for the
E2 Application Protocol (E2AP) of O-RAN.WG3.E2AP, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

E2AP is the interface between a near-real-time RAN Intelligent Controller and an E2
node, over E2. IANA registers PPIDs 70, 71 and 72 to the O-RAN Alliance, as E2-CP,
O-RAN D2 and E2-DU
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.E2_CP`,
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.O_RAN_D2`
and
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.E2_DU`),
and Wireshark's E2AP dissector reads all three, naming 71 E2-UP, so
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches each to it. Its ``E2AP-PDU`` is read through
|pycrate|_'s ``pycrate_asn1dir.E2AP``, as the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.e2ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.e2ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['E2AP']


class E2AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements E2 Application Protocol.

    No IANA service name names a port for E2AP, so it has no registry member,
    and :meth:`index_member` raises as
    :meth:`Application.index_member <pcapkit.protocols.application.application.Application.index_member>`
    does.

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'E2AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["E2 Application Protocol"]:
        """Name of current protocol."""
        return 'E2 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["E2AP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('E2AP',)
