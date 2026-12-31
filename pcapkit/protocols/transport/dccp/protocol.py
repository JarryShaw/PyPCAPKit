# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""DCCP - Datagram Congestion Control Protocol
=================================================

.. module:: pcapkit.protocols.transport.dccp.protocol

:mod:`pcapkit.protocols.transport.dccp.protocol` holds
:class:`~pcapkit.protocols.transport.dccp.protocol.DCCP`, the extractor for the
Datagram Congestion Control Protocol (DCCP) [*]_, whose generic header is:

======= ========= ========================= =======================================
Octets      Bits        Name                    Description
======= ========= ========================= =======================================
  0           0   ``dccp.srcport``          Source Port
  2          16   ``dccp.dstport``          Destination Port
  4          32   ``dccp.hdr_len``          Data Offset
  5          40   ``dccp.ccval``            HC-Sender CCID Value (CCVal)
  5          44   ``dccp.cscov``            Checksum Coverage (CsCov)
  6          48   ``dccp.checksum``         Checksum
  8          64   ``dccp.reserved``         Reserved (Res)
  8          67   ``dccp.type``             Packet Type
  8          71   ``dccp.x``                Extended Sequence Numbers (X)
  9          72   ``dccp.seq_reserved``     Reserved (if X set)
  10         80   ``dccp.seq``              Sequence Number (48 bits if X set)
======= ========= ========================= =======================================

With ``X`` clear, the Sequence Number is 24 bits at octet 9 and the generic
header 12 octets long. The fields of the packet type, then the options, follow.

.. [*] https://en.wikipedia.org/wiki/Datagram_Congestion_Control_Protocol

.. versionadded:: 1.6.0

"""
import collections
from typing import TYPE_CHECKING, cast

from pcapkit.const.dccp.ack_vector_state import AckVectorState as Enum_AckVectorState
from pcapkit.const.dccp.drop_code import DropCode as Enum_DropCode
from pcapkit.const.dccp.feature import Feature as Enum_Feature
from pcapkit.const.dccp.option import Option as Enum_Option
from pcapkit.const.dccp.packet_type import PacketType as Enum_PacketType
from pcapkit.const.dccp.reset_code import ResetCode as Enum_ResetCode
from pcapkit.const.reg.apptype import AppType as Enum_AppType
from pcapkit.const.reg.apptype import TransportProtocol as Enum_TransportProtocol
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import Checksum, Context, Cover, compute_declared
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import check_declared, keep_declared
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.corekit.schema.short_read import cut_at, cut_on_its_own, fill_short_options
from pcapkit.corekit.schema.value_rules import check_rules
from pcapkit.protocols.schema import Schema
from pcapkit.protocols.transport.dccp.const import (ACK_TYPES, DCCP_MAX_HEADER_LEN,
                                                    DCCP_MIN_HEADER_LEN,
                                                    DCCP_SINGLE_OCTET_OPTION_MAX, OPTION_LENGTHS,
                                                    RESET_TYPE, SERVICE_TYPES)
from pcapkit.protocols.transport.dccp.data import DCCP as Data_DCCP
from pcapkit.protocols.transport.dccp.data import AckVector as Data_AckVector
from pcapkit.protocols.transport.dccp.data import AckVectorRun as Data_AckVectorRun
from pcapkit.protocols.transport.dccp.data import Change as Data_Change
from pcapkit.protocols.transport.dccp.data import Confirm as Data_Confirm
from pcapkit.protocols.transport.dccp.data import DataChecksum as Data_DataChecksum
from pcapkit.protocols.transport.dccp.data import DataDropped as Data_DataDropped
from pcapkit.protocols.transport.dccp.data import DataDroppedBlock as Data_DataDroppedBlock
from pcapkit.protocols.transport.dccp.data import ElapsedTime as Data_ElapsedTime
from pcapkit.protocols.transport.dccp.data import InitCookie as Data_InitCookie
from pcapkit.protocols.transport.dccp.data import Mandatory as Data_Mandatory
from pcapkit.protocols.transport.dccp.data import NDPCount as Data_NDPCount
from pcapkit.protocols.transport.dccp.data import Option as Data_Option
from pcapkit.protocols.transport.dccp.data import Padding as Data_Padding
from pcapkit.protocols.transport.dccp.data import SlowReceiver as Data_SlowReceiver
from pcapkit.protocols.transport.dccp.data import Timestamp as Data_Timestamp
from pcapkit.protocols.transport.dccp.data import TimestampEcho as Data_TimestampEcho
from pcapkit.protocols.transport.dccp.data import UnassignedOption as Data_UnassignedOption
from pcapkit.protocols.transport.dccp.mimic import MIMIC_RULES
from pcapkit.protocols.transport.dccp.schema import DCCP as Schema_DCCP
from pcapkit.protocols.transport.dccp.schema import AckVector as Schema_AckVector
from pcapkit.protocols.transport.dccp.schema import Change as Schema_Change
from pcapkit.protocols.transport.dccp.schema import Confirm as Schema_Confirm
from pcapkit.protocols.transport.dccp.schema import DataChecksum as Schema_DataChecksum
from pcapkit.protocols.transport.dccp.schema import DataDropped as Schema_DataDropped
from pcapkit.protocols.transport.dccp.schema import ElapsedTime as Schema_ElapsedTime
from pcapkit.protocols.transport.dccp.schema import InitCookie as Schema_InitCookie
from pcapkit.protocols.transport.dccp.schema import Mandatory as Schema_Mandatory
from pcapkit.protocols.transport.dccp.schema import NDPCount as Schema_NDPCount
from pcapkit.protocols.transport.dccp.schema import Padding as Schema_Padding
from pcapkit.protocols.transport.dccp.schema import SlowReceiver as Schema_SlowReceiver
from pcapkit.protocols.transport.dccp.schema import Timestamp as Schema_Timestamp
from pcapkit.protocols.transport.dccp.schema import TimestampEcho as Schema_TimestampEcho
from pcapkit.protocols.transport.dccp.schema import UnassignedOption as Schema_UnassignedOption
from pcapkit.protocols.transport.dccp.schema import header_length
from pcapkit.protocols.transport.transport import Transport
from pcapkit.utilities.conformance import check_length, engine_verdict
from pcapkit.utilities.contextvars import rebuilding
from pcapkit.utilities.exceptions import ProtocolError, stacklevel
from pcapkit.utilities.warnings import ChecksumWarning, RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, ClassVar, DefaultDict, Iterable, Literal, Optional, Type

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.transport.dccp.schema import Option as Schema_Option
    from pcapkit.protocols.transport.dccp.schema import TypeField as Schema_TypeField

    Option = OrderedMultiDict[Enum_Option, Data_Option]
    OptionParser = Callable[[Schema_Option, NamedArg(Option, 'options')], Data_Option]
    OptionConstructor = Callable[[Enum_Option, DefaultArg(Optional[Data_Option]),
                                  KwArg(Any)], Schema_Option]

__all__ = ['DCCP']


def _checksum_coverage(cscov: 'int', hdr_len: 'int', length: 'int') -> 'int':
    """Octets the checksum covers, pseudo-header aside (:rfc:`4340#section-9.2`).

    Args:
        cscov: Checksum coverage.
        hdr_len: Header length.
        length: Length of the packet.

    Returns:
        ``length`` if ``cscov`` is zero; otherwise the header and the first
        ``(cscov - 1) * 4`` octets of the application data, which may run
        past ``length``.

    """
    if not cscov:
        return length
    return hdr_len + (cscov - 1) * 4


def _read_cover(layer: 'DCCP', octets: 'bytes', schema: 'Schema_DCCP',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover | ChecksumStatus':
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The octets the Checksum Coverage gives, behind the pseudo-header; or
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.INVALID` where
        that coverage runs past the end of the packet (:rfc:`4340#section-9.2`).

    Warns:
        ChecksumWarning: If the coverage runs past the end of the packet.

    """
    length = context.pseudo.info.len
    coverage = _checksum_coverage(layer.info.cscov, layer.info.hdr_len, length)
    if coverage <= length:
        return Cover(octets, {'length': coverage, 'prefix': context.prefix()})
    if not rebuilding.get():
        warn(f'{layer.alias}: checksum coverage {layer.info.cscov} runs past the '
             f'{length} octets of the packet', ChecksumWarning, stacklevel=stacklevel())
    return ChecksumStatus.INVALID


def _make_cover(layer: 'DCCP', octets: 'bytes', schema: 'Schema_DCCP',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover':
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the header built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The octets the Checksum Coverage gives, behind the pseudo-header
        carrying the packet's length.

    """
    ccval, cscov = schema.cscov['ccval'], schema.cscov['cscov']
    coverage = _checksum_coverage(cscov, schema.offset * 4, len(octets))
    # NOTE: A coverage reaching the end is written as CsCov 0, as Linux's
    # dccp_csum_outgoing did, so a computed checksum never covers past it.
    if cscov and coverage >= len(octets):
        schema.cscov = {'ccval': ccval, 'cscov': 0}
        octets, coverage = schema.pack(), len(octets)
    return Cover(octets[:coverage], {'prefix': context.prefix(len(octets))})


class DCCP(Transport[Data_DCCP, Schema_DCCP],
           schema=Schema_DCCP, data=Data_DCCP):
    """This class implements Datagram Congestion Control Protocol.

    No application protocol is registered in :attr:`self.__proto__
    <pcapkit.protocols.transport.dccp.protocol.DCCP.__proto__>`, so the application data
    area is :class:`~pcapkit.protocols.misc.raw.protocol.Raw` unless one is.

    The DCCP options it parses, by :class:`pcapkit.const.dccp.option.Option`
    type:

    .. list-table::
       :header-rows: 1

       * - Option Code
         - Option Parser
         - Option Constructor
       * - :attr:`~pcapkit.const.dccp.option.Option.Padding`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_padding`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_padding`
       * - :attr:`~pcapkit.const.dccp.option.Option.Mandatory`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_mandatory`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_mandatory`
       * - :attr:`~pcapkit.const.dccp.option.Option.Slow_Receiver`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_slow_receiver`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_slow_receiver`
       * - :attr:`~pcapkit.const.dccp.option.Option.Change_L`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_change`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_change`
       * - :attr:`~pcapkit.const.dccp.option.Option.Confirm_L`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_confirm`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_confirm`
       * - :attr:`~pcapkit.const.dccp.option.Option.Change_R`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_change`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_change`
       * - :attr:`~pcapkit.const.dccp.option.Option.Confirm_R`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_confirm`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_confirm`
       * - :attr:`~pcapkit.const.dccp.option.Option.Init_Cookie`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_init_cookie`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_init_cookie`
       * - :attr:`~pcapkit.const.dccp.option.Option.NDP_Count`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_ndp_count`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_ndp_count`
       * - :attr:`~pcapkit.const.dccp.option.Option.Ack_Vector_Nonce_0`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_ack_vector`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_ack_vector`
       * - :attr:`~pcapkit.const.dccp.option.Option.Ack_Vector_Nonce_1`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_ack_vector`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_ack_vector`
       * - :attr:`~pcapkit.const.dccp.option.Option.Data_Dropped`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_data_dropped`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_data_dropped`
       * - :attr:`~pcapkit.const.dccp.option.Option.Timestamp`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_timestamp`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_timestamp`
       * - :attr:`~pcapkit.const.dccp.option.Option.Timestamp_Echo`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_timestamp_echo`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_timestamp_echo`
       * - :attr:`~pcapkit.const.dccp.option.Option.Elapsed_Time`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_elapsed_time`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_elapsed_time`
       * - :attr:`~pcapkit.const.dccp.option.Option.Data_Checksum`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._read_opt_data_checksum`
         - :meth:`~pcapkit.protocols.transport.dccp.protocol.DCCP._make_opt_data_checksum`

    Any other option is kept as its type, length and data, through
    :meth:`_read_opt_unassigned` and :meth:`_make_opt_unassigned`.

    The checksum is computed when :meth:`make` is given none, over the
    ``pseudo`` it is given or by the enclosing IP layer, and verified by that
    layer under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, over the
    part of the packet the Checksum Coverage gives (:rfc:`4340#section-9`).

    .. versionchanged:: 1.12.1

       A header refused reports none of its options' warnings (:issue:`3895`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the packet declares, over the IP pseudo-header and the part of
    #: the packet the Checksum Coverage gives (:rfc:`4340#section-9`).
    __checksum__ = Checksum(field='checksum', pseudo=True, read=_read_cover, make=_make_cover)

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.transport.transport.Transport._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`. Keyed by
    #: port number, and empty until a protocol is registered.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
    )  # type: DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: Width in bits of the ports a bare :class:`int` key of :attr:`__proto__` is
    #: read from (:rfc:`4340#section-5.1`), against which a registrar checks one
    #: (:issue:`3777`).
    __proto_bits__: 'ClassVar[int]' = 16

    #: What :attr:`__proto__` is keyed by -- the enum a key must be a member of,
    #: and whether a bare :class:`int` is valid too, as for
    #: :attr:`TCP.__proto_key__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto_key__>`.
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_AppType, True)

    #: Option type to method mapping, see :meth:`_read_dccp_options` and
    #: :meth:`_make_dccp_options`. A :class:`str` value names the methods
    #: ``_read_opt_${name}`` and ``_make_opt_${name}``, falling back to
    #: :meth:`_read_opt_unassigned` and :meth:`_make_opt_unassigned` when the
    #: class has no such method; any other value is a ``(parser, constructor)``
    #: pair of callables.
    __option__ = collections.defaultdict(
        lambda: 'unassigned',
        {
            Enum_Option.Padding: 'padding',                 # [RFC 4340] Padding
            Enum_Option.Mandatory: 'mandatory',             # [RFC 4340] Mandatory
            Enum_Option.Slow_Receiver: 'slow_receiver',     # [RFC 4340] Slow Receiver
            Enum_Option.Change_L: 'change',                 # [RFC 4340] Change L
            Enum_Option.Confirm_L: 'confirm',               # [RFC 4340] Confirm L
            Enum_Option.Change_R: 'change',                 # [RFC 4340] Change R
            Enum_Option.Confirm_R: 'confirm',               # [RFC 4340] Confirm R
            Enum_Option.Init_Cookie: 'init_cookie',         # [RFC 4340] Init Cookie
            Enum_Option.NDP_Count: 'ndp_count',             # [RFC 4340] NDP Count
            Enum_Option.Ack_Vector_Nonce_0: 'ack_vector',   # [RFC 4340] Ack Vector [Nonce 0]
            Enum_Option.Ack_Vector_Nonce_1: 'ack_vector',   # [RFC 4340] Ack Vector [Nonce 1]
            Enum_Option.Data_Dropped: 'data_dropped',       # [RFC 4340] Data Dropped
            Enum_Option.Timestamp: 'timestamp',             # [RFC 4340] Timestamp
            Enum_Option.Timestamp_Echo: 'timestamp_echo',   # [RFC 4340] Timestamp Echo
            Enum_Option.Elapsed_Time: 'elapsed_time',       # [RFC 4340] Elapsed Time
            Enum_Option.Data_Checksum: 'data_checksum',     # [RFC 4340] Data Checksum
        },
    )  # type: DefaultDict[int, str | tuple[OptionParser, OptionConstructor]]

    #: Whether :meth:`make` left the checksum for the enclosing IP layer to
    #: compute, see :mod:`pcapkit.protocols.misc.checksum.ip_pseudo.protocol`.
    _checksum_pending = False

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Datagram Congestion Control Protocol"]':
        """Name of current protocol."""
        return 'Datagram Congestion Control Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.hdr_len

    @property
    def src(self) -> 'Enum_AppType':
        """Source port."""
        return self._info.srcport

    @property
    def dst(self) -> 'Enum_AppType':
        """Destination port."""
        return self._info.dstport

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DCCP':  # pylint: disable=unused-argument
        """Read Datagram Congestion Control Protocol (DCCP).

        Structure of DCCP generic header with ``X`` set [:rfc:`4340`]::

             0                   1                   2                   3
             0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
            |          Source Port          |           Dest Port           |
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
            |  Data Offset  | CCVal | CsCov |           Checksum            |
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
            |     |       |X|               |                               .
            | Res | Type  |=|   Reserved    |  Sequence Number (high bits)  .
            |     |       |1|               |                               .
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
            .                  Sequence Number (low bits)                   |
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Acknowledgement Number Subheader of every packet type but
        DCCP-Request, DCCP-Data and DCCP-Listen follows, then the Service Code
        of a DCCP-Request, DCCP-Response or DCCP-Listen (:rfc:`5596`), or the
        Reset Code and Data octets of a DCCP-Reset, then the options.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Data Offset is smaller than the header the
                packet type has, or declares more header than the data holds
                (:rfc:`4340#section-5.1`). Parsed on its own, a Data Offset or
                Type the cut left as zero and the end of the data inside the
                header are the short read's (:issue:`2880`). On a construction,
                if a Reserved field is set (:rfc:`4340#section-5.1`), unless the
                engine :data:`~pcapkit.utilities.config.MIMIC` names accepts it
                (:ref:`mimic-mode-dccp`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a Reserved field is
                set, unless that engine accepts it.

        .. versionchanged:: 1.12.1

           Parsed on its own, a header the data ends inside the options of reads
           short and rebuilds as captured, rather than being refused
           (:issue:`3799`), between an option's type and length octets too
           (:issue:`3832`).

        .. versionchanged:: 1.13.0

           A Reserved field set is warned of, and refused on a construction
           (:issue:`4323`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__
        check_rules(schema, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved))

        code = schema.type['type']
        dccp = Data_DCCP(
            srcport=schema.srcport,
            dstport=schema.dstport,
            hdr_len=schema.offset * 4,
            ccval=schema.cscov['ccval'],
            cscov=schema.cscov['cscov'],
            checksum=schema.checksum,
            reserved=schema.type['reserved'],
            type=Enum_PacketType.get(code),
            x=bool(schema.type['x']),
            seq=schema.seq,
        )

        # NOTE: On its own, a Type the cut left as zero says nothing of the header, so only a Data
        # Offset below every type's is refused, and none the cut left as zero is (#2880).
        fixed = least = header_length(schema.type)
        what = f'a {dccp.type.name}'
        if cut_on_its_own(schema, 'type'):
            least = 0 if cut_on_its_own(schema, 'offset') else DCCP_MIN_HEADER_LEN
            what = 'any packet type'
        if dccp.hdr_len < least:
            raise ProtocolError(f'{self.alias}: header length {dccp.hdr_len} is shorter than the '
                                f'{least} octets of {what}')
        # NOTE: On its own the end of the data inside the header is its short read's too.
        if len(self) < dccp.hdr_len and not cut_on_its_own(schema):
            raise ProtocolError(f'{self.alias}: header length {dccp.hdr_len} runs past the end of '
                                f'the data ({len(self)} octets)')

        if dccp.x:
            dccp.__update__(seq_reserved=schema.seq_reserved)
        if code in ACK_TYPES:
            dccp.__update__(ack_reserved=schema.ack_reserved, ack=schema.ack)
        if code in SERVICE_TYPES:
            dccp.__update__(service_code=schema.service_code)
        if code == RESET_TYPE:
            dccp.__update__(reset_code=Enum_ResetCode.get(schema.reset_code),
                            reset_data=schema.reset_data)
        if dccp.hdr_len > fixed:
            dccp.__update__(options=self._read_dccp_options())

        return self._decode_next_layer(dccp, (dccp.srcport.port, dccp.dstport.port), length - dccp.hdr_len)

    def make(self, *,
             srcport: 'Enum_AppType | int' = 0,
             dstport: 'Enum_AppType | int' = 0,
             ccval: 'int' = 0,
             cscov: 'int' = 0,
             checksum: 'Optional[bytes]' = None,
             reserved: 'int' = 0,
             type: 'Enum_PacketType | int' = Enum_PacketType.DCCP_Request,  # pylint: disable=redefined-builtin
             x: 'bool' = True,
             seq_reserved: 'int' = 0,
             seq: 'int' = 0,
             ack_reserved: 'int' = 0,
             ack: 'int' = 0,
             service_code: 'int' = 0,
             reset_code: 'Enum_ResetCode | int' = Enum_ResetCode.Unspecified,
             reset_data: 'bytes' = bytes(3),
             options: 'Optional[list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option]' = None,  # pylint: disable=line-too-long
             payload: 'bytes | ProtocolBase | Schema' = b'',
             pseudo: 'Optional[IP_Pseudo]' = None,
             **kwargs: 'Any') -> 'Schema_DCCP':
        """Make (construct) packet data.

        Args:
            srcport: Source port.
            dstport: Destination port.
            ccval: Value used by the HC-Sender CCID.
            cscov: Checksum coverage, see :rfc:`4340#section-9.2`; written as
                zero where it reaches the end of the packet and the checksum is
                computed, as Linux did.
            checksum: Checksum; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on,
                computed over ``pseudo`` and the part of the packet ``cscov``
                gives, or left to an IP layer this packet is the payload of;
                zero otherwise.
            reserved: Reserved bits (``Res``).
            type: Packet type.
            x: Whether the sequence and acknowledgement numbers are 48 bits
                rather than 24 bits.
            seq_reserved: Reserved octet ahead of a 48-bit sequence number.
            seq: Sequence number.
            ack_reserved: Reserved bits of the acknowledgement number
                subheader, in a packet type that carries one.
            ack: Acknowledgement number, in a packet type that carries one.
            service_code: Service code of a DCCP-Request, DCCP-Response or
                DCCP-Listen.
            reset_code: Reset code of a DCCP-Reset.
            reset_data: Data 1, Data 2 and Data 3 of a DCCP-Reset.
            options: DCCP options, padded with Padding options to a multiple
                of 32 bits.
            payload: Payload, i.e. the application data area.
            pseudo: Pseudo-header of the enclosing IP layer; its length is
                replaced by this packet's own.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``srcport`` or ``dstport`` is a :obj:`bool`,
                ``type`` (4 bits), ``reset_code`` (8 bits) or the type of an
                option in ``options`` (8 bits) is a name, a :obj:`bool`, or a
                member or code that does not fit its field,
                the header with its options runs past the 1020 octets a Data
                Offset can give, an option maker rejects its option, a numeric
                field does not fit its width, ``checksum`` is not two octets,
                or ``reset_data`` is not three; or if ``reserved``,
                ``seq_reserved`` or ``ack_reserved`` is nonzero where the packet
                holds it, unless the engine :data:`~pcapkit.utilities.config.MIMIC`
                names accepts a Reserved field set (:ref:`mimic-mode-dccp`,
                :issue:`4323`).

        """
        code = self._make_index(type, Enum_PacketType, bits=4, name='type')
        type_field = {
            'reserved': self._make_uint(reserved, bits=3, name='reserved'),
            'type': int(code),
            'x': int(x),
        }  # type: Schema_TypeField
        ccval = self._make_uint(ccval, bits=4, name='ccval')
        cscov = self._make_uint(cscov, bits=4, name='cscov')
        seq_bits = (6 if x else 3) * 8

        if options is not None:
            options_value, options_length = self._make_dccp_options(options)
        else:
            options_value, options_length = [], 0

        hdr_len = header_length(type_field) + options_length
        if hdr_len > DCCP_MAX_HEADER_LEN:
            raise ProtocolError(f'{self.alias}: header length {hdr_len} exceeds '
                                f'{DCCP_MAX_HEADER_LEN} octets')

        seq_reserved = self._make_uint(seq_reserved, bits=8, name='seq_reserved')
        ack_reserved = self._make_uint(ack_reserved, bits=(2 if x else 1) * 8, name='ack_reserved')
        schema = Schema_DCCP(
            srcport=self._make_port(srcport, Enum_TransportProtocol.dccp),
            dstport=self._make_port(dstport, Enum_TransportProtocol.dccp),
            offset=hdr_len // 4,
            cscov={
                'ccval': ccval,
                'cscov': cscov,
            },
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            type=type_field,
            seq_reserved=seq_reserved,
            seq=self._make_uint(seq, bits=seq_bits, name='sequence number'),
            ack_reserved=ack_reserved,
            ack=self._make_uint(ack, bits=seq_bits, name='acknowledgement number'),
            service_code=self._make_uint(service_code, bits=32, name='service code'),
            reset_code=self._make_index(reset_code, Enum_ResetCode, bits=8, name='reset code'),
            reset_data=self._make_octets(reset_data, size=3, name='reset data'),
            options=options_value,
            payload=payload,
        )
        compute_declared(self, schema, checksum, Context(pseudo=pseudo))
        return schema

    @classmethod
    def register_option(cls, code: 'Enum_Option', meth: 'str | tuple[OptionParser, OptionConstructor]') -> 'None':
        """Register an option parser.

        Args:
            code: DCCP option type.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct the option; see
                :attr:`__option__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op.

        """
        incumbent = cls.__option__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'option {code} already registered, overwriting', RegistryWarning)
        cls.__option__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.DCCP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: The fields of its data models a rebuild computes (:issue:`4409`).
    __rebuild_computed__ = {
        Data_DCCP: ('hdr_len', 'checksum_status'),
        # NOTE: An option's type is its code, given apart from its fields.
        Data_Option: ('type', 'length'),
        # NOTE: Read off its type, Ack Vector [Nonce 0] or [Nonce 1].
        Data_AckVector: ('nonce',),
    }

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    def __length_hint__(self) -> 'Literal[12]':
        """Return an estimated length for the object."""
        return DCCP_MIN_HEADER_LEN  # type: ignore[return-value]

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_DCCP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``type``, ``x`` and ``options``,
            which a cut capture's Data Offset decides.

        .. versionchanged:: 1.13.0

           A cut capture's options given without ``length`` count as the
           octets their makers write, so the rebuild gives the capture's
           octets back rather than raising :exc:`AttributeError`
           (:issue:`4078`).

           Derived from :attr:`__rebuild_aliases__` but for ``type``, ``x`` and
           ``options``, so a field absent from ``data`` is left out, for
           :meth:`make`'s default, and a ``pseudo`` a hand-edited ``data`` adds takes
           effect (:issue:`4407`).

        """
        options, type_, x = data.get('options'), data.type, data.x
        if cut_at(data) is not None:
            # NOTE: A Data Offset the data ended before rebuilds as parsed (#2880). Only a Type the
            # cut left as zero has more header than it, and a DCCP-Data stands in, past the cut.
            fixed = header_length({'reserved': data.reserved, 'type': int(type_), 'x': int(x)})
            if DCCP_MIN_HEADER_LEN <= data.hdr_len < fixed:
                type_, x, fixed = cast('Enum_PacketType', Enum_PacketType.DCCP_Data), False, DCCP_MIN_HEADER_LEN
            padding = Data_Padding(type=cast('Enum_Option', Enum_Option.Padding), length=1)
            # NOTE: An option without its length counts as the octets its maker writes (#4078).
            proto = cls()

            def width(code: 'Enum_Option', option: 'Data_Option') -> 'int':
                return len(proto._option_maker(code)(code, option).pack())

            options, _ = fill_short_options(data, options, data.hdr_len - fixed, (Enum_Option.Padding, padding),
                                            width=width)
        return {**super()._make_data(data), 'type': type_, 'x': x, 'options': options}

    def _read_dccp_options(self) -> 'Option':
        """Read DCCP option list.

        Returns:
            Extracted DCCP options.

        Raises:
            ProtocolError: As :meth:`_check_option_length` does.

        Warns:
            ProtocolWarning: As :meth:`_check_option_length` does.

        .. versionchanged:: 1.10.0

           An option whose Length its RFC, :rfc:`4340` or :rfc:`4342`, does not
           allow its type is warned of, and refused on a construction, whichever
           parser :attr:`__option__` names for it (:issue:`3318`,
           :issue:`3335`).

        .. versionchanged:: 1.12.1

           The data of an option the data ends before the Length of keeps its
           type octet for the rebuild to write, through
           :func:`~pcapkit.corekit.schema.declared_length.keep_declared`
           (:issue:`3832`).

        """
        options = OrderedMultiDict()  # type: Option
        for schema in self.__header__.options:
            code = schema.type
            self._check_option_length(schema)
            name = self._lookup_registry(self.__option__, code)

            if isinstance(name, str):
                meth = cast('OptionParser',
                            getattr(self, f'_read_opt_{name}', self._read_opt_unassigned))
            else:
                meth = name[0]
            data = meth(schema, options=options)
            # NOTE: An option the data ends before the Length of rebuilds as its type octet, not as its
            # maker writes a Length (#3832).
            options.add(code, keep_declared(data, bytes(schema) if cut_on_its_own(schema, 'length') else None))
        return options

    def _make_dccp_options(self, options: 'list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option') -> 'tuple[list[Schema_Option | bytes], int]':  # pylint: disable=line-too-long
        """Make options for DCCP.

        Args:
            options: DCCP options

        Returns:
            Tuple of options and total length of options.

        Raises:
            ProtocolError: If the type of an option, given in a ``(type,
                kwargs)`` pair or as the key of a container, is a name, a
                :obj:`bool` or a code its field cannot carry, or if an option
                given as raw octets is empty (:issue:`2723`); or, on a
                construction, if an option's ``__declared__`` octets read as
                other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            UnexpectedKeyword: If a keyword given for an option is none its
                builder declares (:issue:`3572`).
            TypeError: If ``options`` is neither a :obj:`list` nor a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        Note:
            The options are emitted in the given order, Padding included, so
            that a parsed option list re-emits the same octets. Padding
            options are added after them only when the list does not end on a
            32-bit boundary (:rfc:`4340#section-5.8`).

        .. versionchanged:: 1.12.1

           An option of a container is written as the ``__declared__`` octets
           its data holds, where it holds them (:issue:`3832`).

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

           Refuses ``options`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        self._check_collection(options, name='options')
        options_list = []  # type: list[Schema_Option | bytes]
        if isinstance(options, list):
            for item in options:
                if isinstance(item, bytes) and not item:
                    raise ProtocolError(f'{self.alias}: invalid option: {item!r} holds no type octet')
                if isinstance(item, (bytes, Schema)):
                    options_list.append(item)
                else:
                    kind, args = cast('tuple[Enum_Option | int, dict[str, Any]]', item)
                    code = self._make_index(kind, Enum_Option, bits=8, name='option type')
                    maker = self._option_maker(code)
                    self._check_builder(maker, args, name=f'[Opt {code}]')
                    options_list.append(maker(code, **args))
        else:
            for key, option in options.items(multi=True):
                code = self._make_index(key, Enum_Option, bits=8, name='option type')
                maker = self._option_maker(code)
                self._check_builder(maker, option, name=f'[Opt {code}]', whole=True)
                option = self._fill_item(maker, option)
                # NOTE: An option the data ended before the Length of is its type octet captured (#3832),
                # which a construction reads again (#3519).
                declared = check_declared(option, f'{self.alias}: [Opt {code}]', self._reread_option,
                                          lambda read, maker=maker, code=code: maker(code, read).pack())
                options_list.append(maker(code, option) if declared is None else declared)

        total_length = sum(len(item) if isinstance(item, bytes) else len(item.pack())
                           for item in options_list)
        pad_len = pad_length(total_length, 4)
        if pad_len:
            options_list.extend(self._make_opt_padding(Enum_Option.Padding)  # type: ignore[arg-type]
                                for _ in range(pad_len))
            total_length += pad_len
        return options_list, total_length

    def _read_opt_unassigned(self, schema: 'Schema_UnassignedOption', *, options: 'Option') -> 'Data_UnassignedOption':  # pylint: disable=unused-argument
        """Read DCCP unassigned option.

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_UnassignedOption(
            type=schema.type,
            length=schema.length,
            data=schema.data if schema.type > DCCP_SINGLE_OCTET_OPTION_MAX else b'',
        )

    def _read_opt_padding(self, schema: 'Schema_Padding', *, options: 'Option') -> 'Data_Padding':  # pylint: disable=unused-argument
        """Read DCCP padding option.

        Structure of DCCP padding option [:rfc:`4340#section-5.8.1`]:

        .. code-block:: text

           +--------+
           |00000000|
           +--------+
             Type=0

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_Padding(
            type=schema.type,
            length=1,
        )

    def _read_opt_mandatory(self, schema: 'Schema_Mandatory', *, options: 'Option') -> 'Data_Mandatory':  # pylint: disable=unused-argument
        """Read DCCP mandatory option.

        Structure of DCCP mandatory option [:rfc:`4340#section-5.8.2`]:

        .. code-block:: text

           +--------+
           |00000001|
           +--------+
             Type=1

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_Mandatory(
            type=schema.type,
            length=1,
        )

    def _read_opt_slow_receiver(self, schema: 'Schema_SlowReceiver', *, options: 'Option') -> 'Data_SlowReceiver':  # pylint: disable=unused-argument
        """Read DCCP slow receiver option.

        Structure of DCCP slow receiver option [:rfc:`4340#section-11.6`]:

        .. code-block:: text

           +--------+
           |00000010|
           +--------+
             Type=2

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_SlowReceiver(
            type=schema.type,
            length=1,
        )

    def _read_opt_change(self, schema: 'Schema_Change', *, options: 'Option') -> 'Data_Change':  # pylint: disable=unused-argument
        """Read DCCP Change L or Change R option.

        Structure of DCCP Change options [:rfc:`4340#section-6.1`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------
           |  Type  | Length |Feature#| Value(s) ...
           +--------+--------+--------+--------+--------
           Type=32 or 34

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_Change(
            type=schema.type,
            length=schema.length,
            feature=Enum_Feature.get(schema.feature) if schema.length > 2 else None,
            value=schema.value,
        )

    def _read_opt_confirm(self, schema: 'Schema_Confirm', *, options: 'Option') -> 'Data_Confirm':  # pylint: disable=unused-argument
        """Read DCCP Confirm L or Confirm R option.

        Structure of DCCP Confirm options [:rfc:`4340#section-6.2`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------
           |  Type  | Length |Feature#| Value(s) ...
           +--------+--------+--------+--------+--------
           Type=33 or 35

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_Confirm(
            type=schema.type,
            length=schema.length,
            feature=Enum_Feature.get(schema.feature) if schema.length > 2 else None,
            value=schema.value,
        )

    def _read_opt_init_cookie(self, schema: 'Schema_InitCookie', *, options: 'Option') -> 'Data_InitCookie':  # pylint: disable=unused-argument
        """Read DCCP init cookie option.

        Structure of DCCP init cookie option [:rfc:`4340#section-8.1.4`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------+--------
           |00100100| Length |         Init Cookie Value   ...
           +--------+--------+--------+--------+--------+--------
            Type=36

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_InitCookie(
            type=schema.type,
            length=schema.length,
            cookie=schema.cookie,
        )

    def _read_opt_ndp_count(self, schema: 'Schema_NDPCount', *, options: 'Option') -> 'Data_NDPCount':  # pylint: disable=unused-argument
        """Read DCCP NDP count option.

        Structure of DCCP NDP count option [:rfc:`4340#section-7.7`]:

        .. code-block:: text

           +--------+--------+-------- ... --------+
           |00100101| Length |      NDP Count      |
           +--------+--------+-------- ... --------+
            Type=37  Len=3-8       (1-6 bytes)

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_NDPCount(
            type=schema.type,
            length=schema.length,
            count=schema.count,
        )

    def _read_opt_ack_vector(self, schema: 'Schema_AckVector', *, options: 'Option') -> 'Data_AckVector':  # pylint: disable=unused-argument
        """Read DCCP Ack Vector option.

        Structure of DCCP Ack Vector options [:rfc:`4340#section-11.4`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------+--------
           |0010011?| Length |SSLLLLLL|SSLLLLLL|SSLLLLLL|  ...
           +--------+--------+--------+--------+--------+--------
           Type=38/39         \\___________ Vector ___________...

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_AckVector(
            type=schema.type,
            length=schema.length,
            nonce=schema.type - Enum_Option.Ack_Vector_Nonce_0,
            vector=tuple(Data_AckVectorRun(
                state=Enum_AckVectorState.get(octet >> 6),
                run_length=octet & 0x3F,
            ) for octet in schema.vector),
        )

    def _read_opt_data_dropped(self, schema: 'Schema_DataDropped', *, options: 'Option') -> 'Data_DataDropped':  # pylint: disable=unused-argument
        """Read DCCP data dropped option.

        Structure of DCCP data dropped option [:rfc:`4340#section-11.7`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------+--------
           |00101000| Length | Block  | Block  | Block  |  ...
           +--------+--------+--------+--------+--------+--------
            Type=40          \\___________ Vector ___________ ...

        A block is a normal block, ``0`` then a 7-bit run length, or a drop
        block, ``1`` then a 3-bit drop code and a 4-bit run length.

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_DataDropped(
            type=schema.type,
            length=schema.length,
            vector=tuple(Data_DataDroppedBlock(
                dropped=True,
                code=Enum_DropCode.get((octet >> 4) & 0x07),
                run_length=octet & 0x0F,
            ) if octet & 0x80 else Data_DataDroppedBlock(
                dropped=False,
                code=None,
                run_length=octet,
            ) for octet in schema.vector),
        )

    def _read_opt_timestamp(self, schema: 'Schema_Timestamp', *, options: 'Option') -> 'Data_Timestamp':  # pylint: disable=unused-argument
        """Read DCCP timestamp option.

        Structure of DCCP timestamp option [:rfc:`4340#section-13.1`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------+--------+
           |00101001|00000110|          Timestamp Value          |
           +--------+--------+--------+--------+--------+--------+
            Type=41  Length=6

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_Timestamp(
            type=schema.type,
            length=schema.length,
            timestamp=schema.timestamp,
        )

    def _read_opt_timestamp_echo(self, schema: 'Schema_TimestampEcho', *, options: 'Option') -> 'Data_TimestampEcho':  # pylint: disable=unused-argument
        """Read DCCP timestamp echo option.

        Structure of DCCP timestamp echo option [:rfc:`4340#section-13.3`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------+--------+
           |00101010| Length |           Timestamp Echo          |
           +--------+--------+--------+--------+--------+--------+
            Type=42
           +--------+--------+------- ... -------+
           |   Elapsed Time  |  (6 or 8 octets)  |  (Length 8 or 10)
           +--------+--------+------- ... -------+

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_TimestampEcho(
            type=schema.type,
            length=schema.length,
            timestamp=schema.timestamp,
            elapsed=schema.elapsed if schema.length > 6 else None,
        )

    def _read_opt_elapsed_time(self, schema: 'Schema_ElapsedTime', *, options: 'Option') -> 'Data_ElapsedTime':  # pylint: disable=unused-argument
        """Read DCCP elapsed time option.

        Structure of DCCP elapsed time option [:rfc:`4340#section-13.2`]:

        .. code-block:: text

           +--------+--------+--------+--------+
           |00101011|00000100|  Elapsed Time   |
           +--------+--------+--------+--------+
            Type=43    Len=4
           +--------+--------+--------+--------+--------+--------+
           |00101011|00000110|            Elapsed Time           |
           +--------+--------+--------+--------+--------+--------+
            Type=43    Len=6

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_ElapsedTime(
            type=schema.type,
            length=schema.length,
            elapsed=schema.elapsed,
        )

    def _read_opt_data_checksum(self, schema: 'Schema_DataChecksum', *, options: 'Option') -> 'Data_DataChecksum':  # pylint: disable=unused-argument
        """Read DCCP data checksum option.

        Structure of DCCP data checksum option [:rfc:`4340#section-9.3`]:

        .. code-block:: text

           +--------+--------+--------+--------+--------+--------+
           |00101100|00000110|         CRC-32c                   |
           +--------+--------+--------+--------+--------+--------+
            Type=44  Length=6

        Args:
            schema: parsed option schema
            options: extracted DCCP options

        Returns:
            Parsed option data.

        """
        return Data_DataChecksum(
            type=schema.type,
            length=schema.length,
            checksum=schema.checksum,
        )

    def _make_opt_unassigned(self, code: 'Enum_Option', opt: 'Optional[Data_UnassignedOption]' = None, *,
                             data: 'bytes' = b'',
                             **kwargs: 'Any') -> 'Schema_UnassignedOption':
        """Make DCCP unassigned option.

        Args:
            code: option type
            opt: option data
            data: option data in :obj:`bytes`, none for a single-octet type
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``data`` is given for a single-octet type.

        Note:
            A Loss Event Rate or Receive Rate of a Length other than ``6``
            (:rfc:`4342#section-8`) is not refused here but by
            :meth:`_check_option_length`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it
            and a rebuild of a parse that read one round-trips.

        """
        if opt is not None:
            data = opt.data

        if code <= DCCP_SINGLE_OCTET_OPTION_MAX:
            if data:
                raise ProtocolError(f'{self.alias}: [Opt {code}] single-octet option carries no data')
            return Schema_UnassignedOption(
                type=code,
                length=1,
            )
        return Schema_UnassignedOption(
            type=code,
            length=self._option_length(code, len(data) + 2),
            data=data,
        )

    def _make_opt_padding(self, code: 'Enum_Option', opt: 'Optional[Data_Padding]' = None,
                          **kwargs: 'Any') -> 'Schema_Padding':
        """Make DCCP padding option.

        Args:
            code: option type
            opt: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_Padding(
            type=code,
            length=1,
        )

    def _make_opt_mandatory(self, code: 'Enum_Option', opt: 'Optional[Data_Mandatory]' = None,
                            **kwargs: 'Any') -> 'Schema_Mandatory':
        """Make DCCP mandatory option.

        Args:
            code: option type
            opt: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_Mandatory(
            type=code,
            length=1,
        )

    def _make_opt_slow_receiver(self, code: 'Enum_Option', opt: 'Optional[Data_SlowReceiver]' = None,
                                **kwargs: 'Any') -> 'Schema_SlowReceiver':
        """Make DCCP slow receiver option.

        Args:
            code: option type
            opt: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_SlowReceiver(
            type=code,
            length=1,
        )

    def _make_opt_change(self, code: 'Enum_Option', opt: 'Optional[Data_Change]' = None, *,
                         feature: 'Optional[Enum_Feature | int]' = Enum_Feature.Congestion_Control_ID,
                         value: 'bytes' = b'',
                         **kwargs: 'Any') -> 'Schema_Change':
        """Make DCCP Change L or Change R option.

        Args:
            code: option type
            opt: option data
            feature: feature number, none if :data:`None`
            value: preference list or value, as on the wire
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``value`` is given without a ``feature``, or
                ``feature`` is a name, a :obj:`bool`, or a member or code that
                does not fit 8 bits.

        """
        if opt is not None:
            feature, value = opt.feature, opt.value

        if feature is None:
            if value:
                raise ProtocolError(f'{self.alias}: [Opt {code}] value without a feature number')
            return Schema_Change(
                type=code,
                length=2,
                value=b'',
            )
        return Schema_Change(
            type=code,
            length=self._option_length(code, len(value) + 3),
            feature=self._make_index(feature, Enum_Feature, bits=8, name=f'[Opt {code}] feature'),
            value=value,
        )

    def _make_opt_confirm(self, code: 'Enum_Option', opt: 'Optional[Data_Confirm]' = None, *,
                          feature: 'Optional[Enum_Feature | int]' = Enum_Feature.Congestion_Control_ID,
                          value: 'bytes' = b'',
                          **kwargs: 'Any') -> 'Schema_Confirm':
        """Make DCCP Confirm L or Confirm R option.

        Args:
            code: option type
            opt: option data
            feature: feature number, none if :data:`None`
            value: value, then the preference list for a server-priority
                feature, as on the wire
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``value`` is given without a ``feature``, or
                ``feature`` is a name, a :obj:`bool`, or a member or code that
                does not fit 8 bits.

        """
        if opt is not None:
            feature, value = opt.feature, opt.value

        if feature is None:
            if value:
                raise ProtocolError(f'{self.alias}: [Opt {code}] value without a feature number')
            return Schema_Confirm(
                type=code,
                length=2,
                value=b'',
            )
        return Schema_Confirm(
            type=code,
            length=self._option_length(code, len(value) + 3),
            feature=self._make_index(feature, Enum_Feature, bits=8, name=f'[Opt {code}] feature'),
            value=value,
        )

    def _make_opt_init_cookie(self, code: 'Enum_Option', opt: 'Optional[Data_InitCookie]' = None, *,
                              cookie: 'bytes' = b'',
                              **kwargs: 'Any') -> 'Schema_InitCookie':
        """Make DCCP init cookie option.

        Args:
            code: option type
            opt: option data
            cookie: cookie
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        if opt is not None:
            cookie = opt.cookie

        return Schema_InitCookie(
            type=code,
            length=self._option_length(code, len(cookie) + 2),
            cookie=cookie,
        )

    def _make_opt_ndp_count(self, code: 'Enum_Option', opt: 'Optional[Data_NDPCount]' = None, *,
                            count: 'int' = 0,
                            **kwargs: 'Any') -> 'Schema_NDPCount':
        """Make DCCP NDP count option.

        Args:
            code: option type
            opt: option data, whose length is kept if it has one
            count: count of consecutive non-data packets, written in as few
                octets as hold it
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``count`` is not an unsigned integer that fits six
                octets.

        Note:
            A Length :rfc:`4340#section-7.7` does not allow is not refused here
            but by :meth:`_check_option_length`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it
            and a rebuild of a parse that read one round-trips.

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` is given the length a fresh option
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if opt is not None:
            count, length = opt.count, opt.get('length')
        else:
            count, length = self._make_uint(count, bits=48, name=f'[Opt {code}] NDP count'), None
        if length is None:
            length = self._uint_size(count, minimum=1) + 2

        return Schema_NDPCount(
            type=code,
            length=length,
            count=count,
        )

    def _make_opt_ack_vector(self, code: 'Enum_Option', opt: 'Optional[Data_AckVector]' = None, *,
                             vector: 'Iterable[Data_AckVectorRun | tuple[Enum_AckVectorState | int, int]]' = (),  # pylint: disable=line-too-long
                             **kwargs: 'Any') -> 'Schema_AckVector':
        """Make DCCP Ack Vector option.

        Args:
            code: option type, whose nonce the option carries
            opt: option data
            vector: runs, each a :class:`~pcapkit.protocols.transport.dccp.data.AckVectorRun`
                or a ``(state, run_length)`` pair
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a state is a name, a :obj:`bool`, or a member or
                code that does not fit 2 bits, or a run length does not fit 6
                bits.

        .. versionchanged:: 1.13.0

           Takes a run short of its Run Length as 0 (:issue:`4074`).

        """
        if opt is not None:
            vector = opt.vector

        octets = bytearray()
        for run in vector:
            # NOTE: A run short of its Run Length takes 0, as an item short of a field takes its default (#4074).
            state, run_length = (run.state, run.get('run_length', 0)) if isinstance(run, Data_AckVectorRun) else run
            state = self._make_index(state, Enum_AckVectorState, bits=2, name=f'[Opt {code}] Ack Vector state')
            if not 0 <= run_length <= 0x3F:
                raise ProtocolError(f'{self.alias}: [Opt {code}] invalid Ack Vector run '
                                    f'({state}, {run_length})')
            octets.append((state << 6) | run_length)

        return Schema_AckVector(
            type=code,
            length=self._option_length(code, len(octets) + 2),
            vector=bytes(octets),
        )

    def _make_opt_data_dropped(self, code: 'Enum_Option', opt: 'Optional[Data_DataDropped]' = None, *,
                               vector: 'Iterable[Data_DataDroppedBlock | tuple[Optional[Enum_DropCode | int], int]]' = (),  # pylint: disable=line-too-long
                               **kwargs: 'Any') -> 'Schema_DataDropped':
        """Make DCCP data dropped option.

        Args:
            code: option type
            opt: option data
            vector: blocks, each a
                :class:`~pcapkit.protocols.transport.dccp.data.DataDroppedBlock`
                or a ``(code, run_length)`` pair, ``code`` being :data:`None`
                for a normal block
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a run length does not fit 7 bits in a normal
                block, or in a drop block a run length does not fit 4 bits or
                the drop code is a name, a :obj:`bool`, or a member or code that
                does not fit 3 bits.

        """
        if opt is not None:
            vector = opt.vector

        octets = bytearray()
        for block in vector:
            drop, run_length = (block.code, block.run_length) if isinstance(block, Data_DataDroppedBlock) else block
            if drop is not None:
                drop = self._make_index(drop, Enum_DropCode, bits=3, name=f'[Opt {code}] drop code')
            if drop is None and 0 <= run_length <= 0x7F:
                octets.append(run_length)
            elif drop is not None and 0 <= run_length <= 0x0F:
                octets.append(0x80 | (drop << 4) | run_length)
            else:
                raise ProtocolError(f'{self.alias}: [Opt {code}] invalid Data Dropped block '
                                    f'({drop}, {run_length})')

        return Schema_DataDropped(
            type=code,
            length=self._option_length(code, len(octets) + 2),
            vector=bytes(octets),
        )

    def _make_opt_timestamp(self, code: 'Enum_Option', opt: 'Optional[Data_Timestamp]' = None, *,
                            timestamp: 'int' = 0,
                            **kwargs: 'Any') -> 'Schema_Timestamp':
        """Make DCCP timestamp option.

        Args:
            code: option type
            opt: option data, whose length is kept if it has one
            timestamp: timestamp, in units of 10 microseconds
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``timestamp`` does not fit four octets.

        Note:
            A Length other than ``6`` (:rfc:`4340#section-13.1`) is not refused
            here but by :meth:`_check_option_length`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it
            and a rebuild of a parse that read one round-trips.

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` is given the length a fresh option
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if opt is not None:
            timestamp, length = opt.timestamp, opt.get('length')
        else:
            timestamp, length = self._make_uint(timestamp, bits=32, name=f'[Opt {code}] timestamp'), None
        if length is None:
            length = 6

        return Schema_Timestamp(
            type=code,
            length=length,
            timestamp=timestamp,
        )

    def _make_opt_timestamp_echo(self, code: 'Enum_Option', opt: 'Optional[Data_TimestampEcho]' = None, *,
                                 timestamp: 'int' = 0,
                                 elapsed: 'Optional[int]' = None,
                                 **kwargs: 'Any') -> 'Schema_TimestampEcho':
        """Make DCCP timestamp echo option.

        Args:
            code: option type
            opt: option data, whose length is kept if it has one
            timestamp: timestamp echoed
            elapsed: elapsed time, in hundredths of milliseconds, in two
                octets if it fits and four otherwise; none if :data:`None`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``timestamp`` or ``elapsed`` does not fit four
                octets.

        Note:
            A Length other than ``6``, ``8`` or ``10``
            (:rfc:`4340#section-13.3`) is not refused here but by
            :meth:`_check_option_length`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it
            and a rebuild of a parse that read one round-trips.

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` is given the length a fresh option
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if opt is not None:
            timestamp, elapsed, length = opt.timestamp, opt.elapsed, opt.get('length')
        else:
            timestamp, length = self._make_uint(timestamp, bits=32, name=f'[Opt {code}] timestamp'), None
            if elapsed is not None:
                elapsed = self._make_uint(elapsed, bits=32, name=f'[Opt {code}] elapsed')
        if length is None:
            length = 6 if elapsed is None else 8 if elapsed <= 0xFFFF else 10

        return Schema_TimestampEcho(
            type=code,
            length=length,
            timestamp=timestamp,
            elapsed=elapsed,
        )

    def _make_opt_elapsed_time(self, code: 'Enum_Option', opt: 'Optional[Data_ElapsedTime]' = None, *,
                               elapsed: 'int' = 0,
                               **kwargs: 'Any') -> 'Schema_ElapsedTime':
        """Make DCCP elapsed time option.

        Args:
            code: option type
            opt: option data, whose length is kept if it has one
            elapsed: elapsed time, in hundredths of milliseconds, in two
                octets if it fits and four otherwise
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``elapsed`` does not fit four octets.

        Note:
            A Length other than ``4`` or ``6`` (:rfc:`4340#section-13.2`) is not
            refused here but by :meth:`_check_option_length`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it
            and a rebuild of a parse that read one round-trips.

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` is given the length a fresh option
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if opt is not None:
            elapsed, length = opt.elapsed, opt.get('length')
        else:
            elapsed, length = self._make_uint(elapsed, bits=32, name=f'[Opt {code}] elapsed'), None
        if length is None:
            length = 4 if elapsed <= 0xFFFF else 6

        return Schema_ElapsedTime(
            type=code,
            length=length,
            elapsed=elapsed,
        )

    def _make_opt_data_checksum(self, code: 'Enum_Option', opt: 'Optional[Data_DataChecksum]' = None, *,
                                checksum: 'bytes' = bytes(4),
                                **kwargs: 'Any') -> 'Schema_DataChecksum':
        """Make DCCP data checksum option.

        Args:
            code: option type
            opt: option data
            checksum: CRC-32c of the application data, as on the wire
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Note:
            A ``checksum`` other than four octets, a Length other than ``6``
            (:rfc:`4340#section-9.3`), is not refused here but by
            :meth:`_check_option_length`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it
            and a rebuild of a parse that read one round-trips.

        """
        if opt is not None:
            checksum = opt.checksum

        return Schema_DataChecksum(
            type=code,
            length=self._option_length(code, len(checksum) + 2),
            checksum=checksum,
        )

    def _option_maker(self, code: 'Enum_Option') -> 'OptionConstructor':
        """The constructor :attr:`__option__` holds for ``code``.

        Args:
            code: option type

        Returns:
            The ``_make_opt_*`` method named, or the callable registered.

        """
        name = self._lookup_registry(self.__option__, code)
        if isinstance(name, str):
            return cast('OptionConstructor', getattr(self, f'_make_opt_{name}', self._make_opt_unassigned))
        return name[1]

    def _reread_option(self, octets: 'bytes') -> 'Optional[Data_Option]':
        """Read the octets of one option as a packet holding them alone reads them.

        Args:
            octets: Octets of the option.

        Returns:
            The first option they read as, or :data:`None` where they
            read as none.

        .. versionadded:: 1.12.1

        """
        packet = type(self)(type(self)().pack(options=[octets]))
        options = packet.info.get('options', OrderedMultiDict())
        return next((option for _, option in options.items(multi=True)), None)

    def _option_length(self, code: 'Enum_Option', length: 'int') -> 'int':
        """Check an option length fits its octet.

        Args:
            code: option type
            length: option length

        Returns:
            ``length``.

        Raises:
            ProtocolError: If ``length`` exceeds 255.

        """
        if length > 0xFF:
            raise ProtocolError(f'{self.alias}: [Opt {code}] option length {length} exceeds 255')
        return length

    def _check_option_length(self, schema: 'Schema_Option') -> 'None':
        """Report an option whose Length its RFC does not allow its type.

        The option is read by its Length all the same, each field taking the
        octets that Length gives it (:issue:`3318`).

        Args:
            schema: parsed option schema; one of a type that
                :data:`~pcapkit.protocols.transport.dccp.const.OPTION_LENGTHS`
                lacks passes

        Raises:
            ProtocolError: On a construction, if the Length is none that
                :data:`~pcapkit.protocols.transport.dccp.const.OPTION_LENGTHS`
                gives the type; on a parse too, for an NDP Count of Length ``2``
                under :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``,
                as :ref:`DCCP's Mimic Mode table <mimic-mode-dccp>` lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Length is none
                that :data:`~pcapkit.protocols.transport.dccp.const.OPTION_LENGTHS`
                gives the type, unless the cut left it as zero, parsed on its own.

        .. versionadded:: 1.10.0

        .. versionchanged:: 1.12.1

           A Length the cut left as zero is the short read's (:issue:`3832`).

        """
        lengths = OPTION_LENGTHS.get(schema.type)
        # NOTE: A Length the cut left as zero declares nothing to check (#3832).
        if lengths is None or cut_on_its_own(schema, 'length'):
            return
        check_length(schema.length, (lengths,), MIMIC_RULES.get(schema.type),
                     name=f'{self.alias}: [Opt {schema.type}]', message='{name} invalid length: {length}, {wants}')
