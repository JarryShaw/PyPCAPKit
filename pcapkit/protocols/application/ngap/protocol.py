# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""NGAP - NG application protocol
====================================

.. module:: pcapkit.protocols.application.ngap.protocol

:mod:`pcapkit.protocols.application.ngap.protocol` holds
:class:`~pcapkit.protocols.application.ngap.protocol.NGAP`, the extractor for the
NG Application Protocol (NGAP) [*]_ of 3GPP TS 38.413, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

NGAP is the control plane between a 5G RAN node (gNB or ng-eNB) and an AMF.
It runs over SCTP and is named by the DATA or I-DATA chunk's *payload
protocol identifier* rather than by a port, so :class:`NGAP` is registered on
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>` under
PPID 60
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NG_Application_Protocol`);
see
:func:`pcapkit.foundation.registry.protocols.transport.register_sctp`. Its
``NGAP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.NGAP``, as the family
base describes.

.. versionchanged:: 1.11.0

   PPID 66, whose payload is a DTLS record, dispatches to
   :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, where it was
   registered to :class:`NGAP` and fell back to
   :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`2971`).

.. versionremoved:: 1.12.0

   ``pcapkit.protocols.application.ngap.protocol.load_pycrate``,
   ``pcapkit.protocols.application.ngap.protocol.PDUKind``,
   ``pcapkit.protocols.application.ngap.protocol.Criticality``,
   ``pcapkit.protocols.application.ngap.protocol._PYCRATE``,
   ``pcapkit.protocols.application.ngap.protocol._PDU_LOCK``,
   ``pcapkit.protocols.application.ngap.protocol._convert`` and
   ``pcapkit.protocols.application.ngap.protocol._revert``, and the modules
   ``pcapkit.protocols.application.ngap.schema`` and
   ``pcapkit.protocols.application.ngap.data``, with no alias: they moved to
   :mod:`pcapkit.protocols.application.ap`, the family base every 3GPP
   application protocol shares (:issue:`3012`).

.. [*] https://en.wikipedia.org/wiki/NG_Application_Protocol

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.ngap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.ngap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP
from pcapkit.protocols.application.ap.schema import AP as Schema_AP

if TYPE_CHECKING:
    from typing import Literal

__all__ = ['NGAP']


class NGAP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements NG Application Protocol.

    .. versionchanged:: 1.6.0

       ``procedure`` and ``criticality`` of :meth:`make` take a member or an
       :class:`int` code, resolved with the enumeration's ``get``; a name or a
       :obj:`bool` raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`,
       where a name resolved to its member and a :obj:`bool` was taken as a
       code (:issue:`2594`).

    .. versionchanged:: 1.11.0

       Without |pycrate|_, :meth:`read` and :meth:`make` warn a
       :exc:`~pcapkit.utilities.warnings.MissingExtraWarning` naming
       ``pip install pypcapkit[asn1]`` before raising (:issue:`3659`).

    .. versionchanged:: 1.12.0

       A member of the :class:`~pcapkit.protocols.application.ap.protocol.AP`
       family, which reads and makes the PDU, and whose data model,
       :class:`~pcapkit.protocols.application.ap.data.AP`, :meth:`read` returns
       (:issue:`3012`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'NGAP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> Literal["NG Application Protocol"]:
        """Name of current protocol."""
        return 'NG Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> tuple[Literal["NGAP"]]:
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('NGAP',)

    @classmethod
    def index_member(cls) -> Enum_SCTP:
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.ng_control <pcapkit.const.reg.apptype.sctp.SCTP.ng_control>`,
            SCTP port 38412.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        .. versionchanged:: 1.6.0

           :meth:`~pcapkit.protocols.protocol.Protocol.__index__` returns SCTP
           port 38412, where it raised
           :exc:`~pcapkit.utilities.exceptions.IntError` (:issue:`2627`).

        """
        return Enum_SCTP.ng_control  # type: ignore[return-value]
