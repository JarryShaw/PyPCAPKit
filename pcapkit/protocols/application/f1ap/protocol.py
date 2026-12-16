# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""F1AP - F1 Application Protocol
====================================

.. module:: pcapkit.protocols.application.f1ap.protocol

:mod:`pcapkit.protocols.application.f1ap.protocol` holds
:class:`~pcapkit.protocols.application.f1ap.protocol.F1AP`, the extractor for the
F1 Application Protocol (F1AP) of 3GPP TS 38.473, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

F1AP is the control plane between a gNB-CU and a gNB-DU, over F1.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 62
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_F1_Application_Protocol`)
to it, and its ``F1AP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.F1AP``,
as the family base describes.

Its PDU adds a fourth alternative to the family's, ``choice-extension``, a single
protocol IE that names no procedure, so it has its own :class:`PDUKind`.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.f1ap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.f1ap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.const.reg.apptype.sctp import SCTP as Enum_SCTP
from pcapkit.corekit.enum import EnumLookup
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.protocol import AP, Criticality, _convert, _revert
from pcapkit.protocols.application.ap.schema import AP as Schema_AP
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Optional

    from typing_extensions import Literal

__all__ = ['F1AP', 'PDUKind']


class PDUKind(EnumLookup, StrEnum):
    """Which alternative of the ``F1AP-PDU`` ``CHOICE`` a PDU is.

    The values are spelled as the ASN.1 identifiers, so that a name decoded by
    |pycrate|_ resolves by value.

    """

    #: A procedure's request, or a class 2 procedure's only message.
    INITIATING_MESSAGE = 'initiatingMessage'
    #: A class 1 procedure's successful response.
    SUCCESSFUL_OUTCOME = 'successfulOutcome'
    #: A class 1 procedure's unsuccessful response.
    UNSUCCESSFUL_OUTCOME = 'unsuccessfulOutcome'
    #: A single protocol IE of ``F1AP-PDU-ExtIEs``, which names no procedure.
    CHOICE_EXTENSION = 'choice-extension'


class F1AP(AP[Data_AP, Schema_AP], schema=Schema_AP, data=Data_AP):
    """This class implements F1 Application Protocol."""

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'F1AP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE
    __kind__ = PDUKind

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["F1 Application Protocol"]':
        """Name of current protocol."""
        return 'F1 Application Protocol'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["F1AP"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('F1AP',)

    @classmethod
    def index_member(cls) -> 'Enum_SCTP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.f1_control <pcapkit.const.reg.apptype.sctp.SCTP.f1_control>`,
            SCTP port 38472.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return Enum_SCTP.f1_control  # type: ignore[return-value]

    def make(self, *,  # type: ignore[override]
             kind: 'PDUKind | str' = PDUKind.INITIATING_MESSAGE,
             procedure: 'Optional[Enum_ProcedureCode | int]' = None,
             criticality: 'Criticality | int' = Criticality.reject,
             message: 'Optional[str]' = None,
             value: 'Any' = None,
             data: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_AP':
        """Make (construct) packet data.

        Args:
            kind: Which alternative of the PDU to construct.
            procedure: Procedure code; not used for ``choice-extension``.
            criticality: Criticality of the procedure; not used for
                ``choice-extension``, whose IE carries its own.
            message: Name of the message type, e.g. ``F1SetupRequest``; not
                used for ``choice-extension``.
            value: Message body, as for
                :meth:`AP.make <pcapkit.protocols.application.ap.protocol.AP.make>`;
                for ``choice-extension``, the IE, with its ``id``,
                ``criticality`` and ``value``.
            data: Pre-encoded PDU, used verbatim with every other argument
                ignored.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: As
                :meth:`AP.make <pcapkit.protocols.application.ap.protocol.AP.make>`
                raises, and if ``kind`` is ``choice-extension`` and ``value``
                is not given.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time
                the ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        if data is None and kind == PDUKind.CHOICE_EXTENSION:
            if value is None:
                raise ProtocolError(f"{self.__asn1__}: 'value' is required for a choice-extension "
                                    "when 'data' is not given")
            return self._make_pdu(kind, _revert(value))
        return super().make(kind=kind, procedure=procedure, criticality=criticality,
                            message=message, value=value, data=data, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_pdu(self, kind: 'str', body: 'dict[str, Any]') -> 'Data_AP':
        """Build the data model of a decoded PDU.

        A ``choice-extension`` is one IE with no procedure or message type, so it
        is reported with :data:`None` for both, its IE as the one entry of
        :attr:`~pcapkit.protocols.application.ap.data.AP.ies`, and the IE's
        criticality as the PDU's.

        Args:
            kind: Name of the PDU's alternative.
            body: Value of the alternative.

        Returns:
            Parsed packet data.

        """
        if kind != PDUKind.CHOICE_EXTENSION:
            return super()._read_pdu(kind, body)
        value = _convert(body)
        return self.__data__(
            kind=self.__kind__(kind),
            procedure=None,
            criticality=Criticality.get(body['criticality']),
            message=None,
            ies=(self._read_ie(value),),
            value=value,
        )
