# -*- coding: utf-8 -*-
"""NBAP - Node B Application Part
====================================

.. module:: pcapkit.protocols.application.nbap.protocol

:mod:`pcapkit.protocols.application.nbap.protocol` holds
:class:`~pcapkit.protocols.application.nbap.protocol.NBAP`, the extractor for the
Node B Application Part (NBAP) of 3GPP TS 25.433, a member of the
:class:`~pcapkit.protocols.application.ap.protocol.AP` family.

NBAP is the control plane between an RNC and a Node B, over Iub.
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
dispatches PPID 25
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.NBAP`)
to it, and its ``NBAP-PDU`` is read through |pycrate|_'s ``pycrate_asn1dir.NBAP``,
as the family base describes.

Its PDU is the family's with more in each alternative: a procedure ID pairing the
procedure code with a DD mode, a message discriminator and a transaction ID, and a
fourth alternative, ``outcome``. So it has its own :class:`PDUKind`, its own
enumerations of those fields, and its own data model,
:class:`~pcapkit.protocols.application.nbap.data.NBAP`.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.const.nbap.procedure_code import ProcedureCode as Enum_ProcedureCode
from pcapkit.const.nbap.protocol_ie import ProtocolIE as Enum_ProtocolIE
from pcapkit.corekit.enum import EnumLookup
from pcapkit.protocols.application.ap.protocol import AP, Criticality, _convert, _revert
from pcapkit.protocols.application.ap.schema import AP as Schema_AP
from pcapkit.protocols.application.nbap.data import NBAP as Data_NBAP
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, NoReturn, Optional

    from typing_extensions import Literal

__all__ = ['NBAP', 'PDUKind', 'DDMode', 'MessageDiscriminator']


class PDUKind(EnumLookup, StrEnum):
    """Which alternative of the ``NBAP-PDU`` ``CHOICE`` a PDU is.

    The values are spelled as the ASN.1 identifiers, so that a name decoded by
    |pycrate|_ resolves by value -- including TS 25.433's own spelling of
    ``succesfulOutcome`` and ``unsuccesfulOutcome``.

    """

    #: A procedure's request, or a class 2 procedure's only message.
    INITIATING_MESSAGE = 'initiatingMessage'
    #: A class 1 procedure's successful response.
    SUCCESSFUL_OUTCOME = 'succesfulOutcome'
    #: A class 1 procedure's unsuccessful response.
    UNSUCCESSFUL_OUTCOME = 'unsuccesfulOutcome'
    #: A class 3 procedure's response.
    OUTCOME = 'outcome'


class DDMode(EnumLookup, IntEnum):
    """[DdMode] Duplex mode a procedure applies to.

    The values are the ``ENUMERATED`` root's indices, which is what goes on the
    wire. ``DdMode`` is extensible, so a value past the root is not refused:
    :class:`~pcapkit.protocols.application.nbap.data.NBAP` carries the extension
    addition ``N`` as the :class:`int` ``len(DDMode) + N`` instead of a member.

    """

    #: Time division duplex.
    tdd = 0
    #: Frequency division duplex.
    fdd = 1
    #: Either duplex mode.
    common = 2


class MessageDiscriminator(EnumLookup, IntEnum):
    """[MessageDiscriminator] Whether a message is a common or a dedicated NBAP message.

    The values are the ``ENUMERATED`` indices, which is what goes on the wire.

    """

    #: A common NBAP message.
    common = 0
    #: A dedicated NBAP message.
    dedicated = 1

    @classmethod
    def _missing_(cls, value: 'int') -> 'NoReturn':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        Raises:
            ValueError: Always. ``MessageDiscriminator`` is an ``ENUMERATED`` with
                no extension marker, so a third value cannot be encoded.

        """
        raise ValueError('%r is not a valid %s' % (value, cls.__name__))


class NBAP(AP[Data_NBAP, Schema_AP], schema=Schema_AP, data=Data_NBAP):
    """This class implements Node B Application Part.

    No IANA service name names a port for NBAP, so it has no registry member,
    and :meth:`index_member` raises as
    :meth:`Application.index_member <pcapkit.protocols.application.application.Application.index_member>`
    does.

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    __asn1__ = 'NBAP'
    __procedure__ = Enum_ProcedureCode
    __ie__ = Enum_ProtocolIE
    __kind__ = PDUKind

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Node B Application Part"]':
        """Name of current protocol."""
        return 'Node B Application Part'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["NBAP"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('NBAP',)

    def make(self, *,  # type: ignore[override]
             kind: 'PDUKind | str' = PDUKind.INITIATING_MESSAGE,
             procedure: 'Optional[Enum_ProcedureCode | int]' = None,
             ddmode: 'DDMode | int' = DDMode.common,
             criticality: 'Criticality | int' = Criticality.reject,
             discriminator: 'MessageDiscriminator | int' = MessageDiscriminator.common,
             transaction: 'int' = 0,
             long_transaction: 'bool' = False,
             message: 'Optional[str]' = None,
             value: 'Any' = None,
             data: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_AP':
        """Make (construct) packet data.

        Args:
            kind: Which alternative of the PDU to construct.
            procedure: Procedure code.
            ddmode: DD mode of the procedure; an :class:`int` past the root's
                three values is the extension addition it numbers, as
                :attr:`NBAP.ddmode <pcapkit.protocols.application.nbap.data.NBAP.ddmode>`
                is.
            criticality: Criticality of the procedure.
            discriminator: Message discriminator.
            transaction: Transaction ID.
            long_transaction: Whether ``transaction`` is the 15-bit
                ``longTransActionId`` rather than the 7-bit
                ``shortTransActionId``.
            message: Name of the message type, e.g. ``AuditRequiredIndication``.
            value: Message body, as for
                :meth:`AP.make <pcapkit.protocols.application.ap.protocol.AP.make>`.
            data: Pre-encoded PDU, used verbatim with every other argument
                ignored.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``data`` is not given and either ``procedure`` or
                ``message`` is missing, if ``procedure`` (``0..255``),
                ``criticality`` (two bits), ``discriminator`` (one bit),
                ``transaction`` (seven bits, or fifteen for
                ``long_transaction``) or ``ddmode`` (any index) is a name, a
                :obj:`bool` where the field is wider than one bit, or a value its
                field cannot carry, if |pycrate|_ is not installed, or if the
                arguments do not describe a message the specification can encode.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time
                the ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        if data is not None:
            return self.__schema__(data=bytes(data))

        if procedure is None or message is None:
            raise ProtocolError(f"{self.__asn1__}: 'procedure' and 'message' are required "
                                "when 'data' is not given")
        procedure_ = self._make_index(procedure, self.__procedure__, bits=8, name='procedure code')
        criticality_ = self._make_index(criticality, Criticality, bits=2, name='criticality')
        discriminator_ = self._make_index(discriminator, MessageDiscriminator, bits=1,
                                          name='message discriminator')
        long_ = bool(self._make_uint(long_transaction, bits=1, name='transaction ID kind'))
        transaction_ = self._make_uint(transaction, bits=15 if long_ else 7, name='transaction ID')
        return self._make_pdu(kind, {
            'procedureID': {
                'procedureCode': int(procedure_),
                'ddMode': self._make_ddmode(ddmode),
            },
            'criticality': getattr(criticality_, 'name', criticality_),
            'messageDiscriminator': getattr(discriminator_, 'name', discriminator_),
            'transactionID': ('longTransActionId' if long_ else 'shortTransActionId', transaction_),
            'value': (message, _revert(value)),
        })

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object.

        Every PDU opens with at least five octets under aligned PER: the
        ``CHOICE`` index, the procedure code, two octets holding the DD mode,
        criticality, message discriminator and a short transaction ID, and the
        first octet of the open type's length determinant.

        """
        return 5

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_NBAP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'kind': data.kind,
            'procedure': data.procedure,
            'ddmode': data.ddmode,
            'criticality': data.criticality,
            'discriminator': data.discriminator,
            'transaction': data.transaction,
            'long_transaction': data.long_transaction,
            'message': data.message,
            'value': data.value,
            'data': None,
        }

    def _make_ddmode(self, ddmode: 'Any') -> 'str':
        """Resolve the DD mode given to :meth:`make` to its ASN.1 spelling.

        Args:
            ddmode: A :class:`DDMode` member or an :class:`int` index.

        Returns:
            The root value's identifier, or |pycrate|_'s ``_ext_N`` for the
            extension addition ``N``.

        Raises:
            ProtocolError: If ``ddmode`` is not an :class:`int`, is a
                :obj:`bool`, or is negative.

        """
        # NOTE: An extension addition's index has no upper bound in aligned PER
        # (X.691 (02/2021) §11.6), so neither does this check.
        if not isinstance(ddmode, int) or isinstance(ddmode, bool) or ddmode < 0:
            raise ProtocolError(f'{self.alias}: invalid DD mode: {ddmode!r}')
        if ddmode < len(DDMode):
            return DDMode(ddmode).name
        return f'_ext_{ddmode - len(DDMode)}'

    def _read_pdu(self, kind: 'str', body: 'dict[str, Any]') -> 'Data_NBAP':
        """Build the data model of a decoded PDU.

        Called under :data:`~pcapkit.protocols.application.ap.protocol._PDU_LOCK`,
        as ``body`` is the decoder's own.

        Args:
            kind: Name of the PDU's alternative.
            body: Value of the alternative.

        Returns:
            Parsed packet data.

        """
        message, message_body = body['value']
        value = _convert(message_body)
        ddmode = body['procedureID']['ddMode']
        transaction_kind, transaction = body['transactionID']
        return self.__data__(
            kind=self.__kind__(kind),
            procedure=self.__procedure__.get(body['procedureID']['procedureCode']),
            ddmode=(len(DDMode) + int(ddmode[len('_ext_'):]) if ddmode.startswith('_ext_')
                    else DDMode.get(ddmode)),
            criticality=Criticality.get(body['criticality']),
            discriminator=MessageDiscriminator.get(body['messageDiscriminator']),
            transaction=transaction,
            long_transaction=transaction_kind == 'longTransActionId',
            message=message,
            ies=self._read_ies(value),
            value=value,
        )
