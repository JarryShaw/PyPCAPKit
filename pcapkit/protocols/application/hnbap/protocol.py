# -*- coding: utf-8 -*-
"""HNBAP - Home Node B Application Part
==========================================

.. module:: pcapkit.protocols.application.hnbap.protocol

:mod:`pcapkit.protocols.application.hnbap.protocol` holds
:class:`~pcapkit.protocols.application.hnbap.protocol.HNBAP`, the extractor for the
Home Node B Application Part (HNBAP) of 3GPP TS 25.469, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

HNBAP registers a Home Node B and its UEs with the Home Node B gateway, over Iuh.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 20
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.HNBAP`)
to it, and its ``HNBAP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.HNBAP``, as
the family base describes.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.hnbap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.hnbap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['HNBAP']


class HNBAP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements Home Node B Application Part."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'HNBAP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["Home Node B Application Part"]:
        """Name of current protocol."""
        return 'Home Node B Application Part'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["HNBAP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('HNBAP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.iuhsctpassoc <pcapkit.const.reg.apptype.sctp.SCTP.iuhsctpassoc>`,
            SCTP port 29169.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.iuhsctpassoc  # type: ignore[return-value]
