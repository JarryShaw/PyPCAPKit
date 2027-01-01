# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""SCTP - Stream Control Transmission Protocol
=================================================

.. module:: pcapkit.protocols.transport.sctp.protocol

:mod:`pcapkit.protocols.transport.sctp.protocol` holds
:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`, the extractor for the
Stream Control Transmission Protocol (SCTP) [*]_, whose common header is:

======= ========= ========================= =======================================
Octets      Bits        Name                    Description
======= ========= ========================= =======================================
  0           0   ``sctp.srcport``          Source Port
  2          16   ``sctp.dstport``          Destination Port
  4          32   ``sctp.vtag``             Verification Tag
  8          64   ``sctp.chksum``           Checksum (CRC32c)
  12         96   ``sctp.chunks``           Chunks
======= ========= ========================= =======================================

.. [*] https://en.wikipedia.org/wiki/Stream_Control_Transmission_Protocol

.. versionremoved:: 1.13.0

   ``SCTP.checksum_valid``, ``SCTP.validate_checksum``, ``SCTP.calculate_checksum``
   and ``SCTP.crc32c``, ``pcapkit.protocols.transport.sctp.protocol.CRC32C_TABLE``
   and ``pcapkit.protocols.transport.sctp.const``, with no alias: a parse records
   ``checksum_status`` under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`,
   and :mod:`pcapkit.corekit.checksum.crc` computes the CRC32c (:issue:`3949`).

"""
import collections
import collections.abc
import functools
import struct
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.apptype import TransportProtocol as Enum_TransportProtocol
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.sctp.cause_code import CauseCode as Enum_CauseCode
from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter
from pcapkit.const.sctp.payload_protocol_identifier import \
    PayloadProtocolIdentifier as Enum_PayloadProtocolIdentifier
from pcapkit.corekit.checksum.crc import sctp_checksum, verify_sctp
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import (Algorithm, Checksum, Context, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import check_declared, declared_octets, keep_declared
from pcapkit.corekit.schema.short_read import record_cut, record_frame_cut
from pcapkit.corekit.schema.value_rules import check_rules
from pcapkit.protocols.data import Data
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.protocols.schema import Schema
from pcapkit.protocols.transport.sctp.data import SCTP as Data_SCTP
from pcapkit.protocols.transport.sctp.data import AbortChunk as Data_AbortChunk
from pcapkit.protocols.transport.sctp.data import Chunk as Data_Chunk
from pcapkit.protocols.transport.sctp.data import CookieACKChunk as Data_CookieACKChunk
from pcapkit.protocols.transport.sctp.data import CookieEchoChunk as Data_CookieEchoChunk
from pcapkit.protocols.transport.sctp.data import \
    CookiePreservativeParameter as Data_CookiePreservativeParameter
from pcapkit.protocols.transport.sctp.data import \
    CookieReceivedWhileShuttingDownCause as Data_CookieReceivedWhileShuttingDownCause
from pcapkit.protocols.transport.sctp.data import DATAChunk as Data_DATAChunk
from pcapkit.protocols.transport.sctp.data import DATAChunkFlags as Data_DATAChunkFlags
from pcapkit.protocols.transport.sctp.data import ErrorCause as Data_ErrorCause
from pcapkit.protocols.transport.sctp.data import ErrorChunk as Data_ErrorChunk
from pcapkit.protocols.transport.sctp.data import ForwardTSNChunk as Data_ForwardTSNChunk
from pcapkit.protocols.transport.sctp.data import ForwardTSNStream as Data_ForwardTSNStream
from pcapkit.protocols.transport.sctp.data import \
    ForwardTSNSupportedParameter as Data_ForwardTSNSupportedParameter
from pcapkit.protocols.transport.sctp.data import GapAckBlock as Data_GapAckBlock
from pcapkit.protocols.transport.sctp.data import HeartbeatACKChunk as Data_HeartbeatACKChunk
from pcapkit.protocols.transport.sctp.data import HeartbeatChunk as Data_HeartbeatChunk
from pcapkit.protocols.transport.sctp.data import \
    HeartbeatInfoParameter as Data_HeartbeatInfoParameter
from pcapkit.protocols.transport.sctp.data import \
    HostNameAddressParameter as Data_HostNameAddressParameter
from pcapkit.protocols.transport.sctp.data import IDATAChunk as Data_IDATAChunk
from pcapkit.protocols.transport.sctp.data import IForwardTSNChunk as Data_IForwardTSNChunk
from pcapkit.protocols.transport.sctp.data import IForwardTSNStream as Data_IForwardTSNStream
from pcapkit.protocols.transport.sctp.data import INITACKChunk as Data_INITACKChunk
from pcapkit.protocols.transport.sctp.data import INITChunk as Data_INITChunk
from pcapkit.protocols.transport.sctp.data import \
    InvalidMandatoryParameterCause as Data_InvalidMandatoryParameterCause
from pcapkit.protocols.transport.sctp.data import \
    InvalidStreamIdentifierCause as Data_InvalidStreamIdentifierCause
from pcapkit.protocols.transport.sctp.data import IPv4AddressParameter as Data_IPv4AddressParameter
from pcapkit.protocols.transport.sctp.data import IPv6AddressParameter as Data_IPv6AddressParameter
from pcapkit.protocols.transport.sctp.data import \
    MissingMandatoryParameterCause as Data_MissingMandatoryParameterCause
from pcapkit.protocols.transport.sctp.data import NoUserDataCause as Data_NoUserDataCause
from pcapkit.protocols.transport.sctp.data import OutOfResourceCause as Data_OutOfResourceCause
from pcapkit.protocols.transport.sctp.data import PaddingChunk as Data_PaddingChunk
from pcapkit.protocols.transport.sctp.data import PaddingParameter as Data_PaddingParameter
from pcapkit.protocols.transport.sctp.data import Parameter as Data_Parameter
from pcapkit.protocols.transport.sctp.data import \
    ProtocolViolationCause as Data_ProtocolViolationCause
from pcapkit.protocols.transport.sctp.data import \
    RestartOfAnAssociationWithNewAddressesCause as Data_RestartOfAnAssociationWithNewAddressesCause
from pcapkit.protocols.transport.sctp.data import SACKChunk as Data_SACKChunk
from pcapkit.protocols.transport.sctp.data import ShutdownACKChunk as Data_ShutdownACKChunk
from pcapkit.protocols.transport.sctp.data import ShutdownChunk as Data_ShutdownChunk
from pcapkit.protocols.transport.sctp.data import \
    ShutdownCompleteChunk as Data_ShutdownCompleteChunk
from pcapkit.protocols.transport.sctp.data import StaleCookieCause as Data_StaleCookieCause
from pcapkit.protocols.transport.sctp.data import StateCookieParameter as Data_StateCookieParameter
from pcapkit.protocols.transport.sctp.data import \
    SupportedAddressTypesParameter as Data_SupportedAddressTypesParameter
from pcapkit.protocols.transport.sctp.data import \
    SupportedExtensionsParameter as Data_SupportedExtensionsParameter
from pcapkit.protocols.transport.sctp.data import TBitFlags as Data_TBitFlags
from pcapkit.protocols.transport.sctp.data import UnknownCause as Data_UnknownCause
from pcapkit.protocols.transport.sctp.data import UnknownChunk as Data_UnknownChunk
from pcapkit.protocols.transport.sctp.data import UnknownParameter as Data_UnknownParameter
from pcapkit.protocols.transport.sctp.data import \
    UnrecognizedChunkTypeCause as Data_UnrecognizedChunkTypeCause
from pcapkit.protocols.transport.sctp.data import \
    UnrecognizedParameter as Data_UnrecognizedParameter
from pcapkit.protocols.transport.sctp.data import \
    UnrecognizedParametersCause as Data_UnrecognizedParametersCause
from pcapkit.protocols.transport.sctp.data import \
    UnresolvableAddressCause as Data_UnresolvableAddressCause
from pcapkit.protocols.transport.sctp.data import \
    UserInitiatedAbortCause as Data_UserInitiatedAbortCause
from pcapkit.protocols.transport.sctp.mimic import MIMIC_RULES
from pcapkit.protocols.transport.sctp.schema import SCTP as Schema_SCTP
from pcapkit.protocols.transport.sctp.schema import AbortChunk as Schema_AbortChunk
from pcapkit.protocols.transport.sctp.schema import CookieACKChunk as Schema_CookieACKChunk
from pcapkit.protocols.transport.sctp.schema import CookieEchoChunk as Schema_CookieEchoChunk
from pcapkit.protocols.transport.sctp.schema import \
    CookiePreservativeParameter as Schema_CookiePreservativeParameter
from pcapkit.protocols.transport.sctp.schema import \
    CookieReceivedWhileShuttingDownCause as Schema_CookieReceivedWhileShuttingDownCause
from pcapkit.protocols.transport.sctp.schema import DATAChunk as Schema_DATAChunk
from pcapkit.protocols.transport.sctp.schema import ErrorChunk as Schema_ErrorChunk
from pcapkit.protocols.transport.sctp.schema import ForwardTSNChunk as Schema_ForwardTSNChunk
from pcapkit.protocols.transport.sctp.schema import ForwardTSNStream as Schema_ForwardTSNStream
from pcapkit.protocols.transport.sctp.schema import \
    ForwardTSNSupportedParameter as Schema_ForwardTSNSupportedParameter
from pcapkit.protocols.transport.sctp.schema import GapAckBlock as Schema_GapAckBlock
from pcapkit.protocols.transport.sctp.schema import HeartbeatACKChunk as Schema_HeartbeatACKChunk
from pcapkit.protocols.transport.sctp.schema import HeartbeatChunk as Schema_HeartbeatChunk
from pcapkit.protocols.transport.sctp.schema import \
    HeartbeatInfoParameter as Schema_HeartbeatInfoParameter
from pcapkit.protocols.transport.sctp.schema import \
    HostNameAddressParameter as Schema_HostNameAddressParameter
from pcapkit.protocols.transport.sctp.schema import IDATAChunk as Schema_IDATAChunk
from pcapkit.protocols.transport.sctp.schema import IForwardTSNChunk as Schema_IForwardTSNChunk
from pcapkit.protocols.transport.sctp.schema import IForwardTSNStream as Schema_IForwardTSNStream
from pcapkit.protocols.transport.sctp.schema import INITACKChunk as Schema_INITACKChunk
from pcapkit.protocols.transport.sctp.schema import INITChunk as Schema_INITChunk
from pcapkit.protocols.transport.sctp.schema import \
    InvalidMandatoryParameterCause as Schema_InvalidMandatoryParameterCause
from pcapkit.protocols.transport.sctp.schema import \
    InvalidStreamIdentifierCause as Schema_InvalidStreamIdentifierCause
from pcapkit.protocols.transport.sctp.schema import \
    IPv4AddressParameter as Schema_IPv4AddressParameter
from pcapkit.protocols.transport.sctp.schema import \
    IPv6AddressParameter as Schema_IPv6AddressParameter
from pcapkit.protocols.transport.sctp.schema import \
    MissingMandatoryParameterCause as Schema_MissingMandatoryParameterCause
from pcapkit.protocols.transport.sctp.schema import NoUserDataCause as Schema_NoUserDataCause
from pcapkit.protocols.transport.sctp.schema import OutOfResourceCause as Schema_OutOfResourceCause
from pcapkit.protocols.transport.sctp.schema import PaddingChunk as Schema_PaddingChunk
from pcapkit.protocols.transport.sctp.schema import PaddingParameter as Schema_PaddingParameter
from pcapkit.protocols.transport.sctp.schema import \
    ProtocolViolationCause as Schema_ProtocolViolationCause
from pcapkit.protocols.transport.sctp.schema import \
    RestartOfAnAssociationWithNewAddressesCause as \
    Schema_RestartOfAnAssociationWithNewAddressesCause
from pcapkit.protocols.transport.sctp.schema import SACKChunk as Schema_SACKChunk
from pcapkit.protocols.transport.sctp.schema import ShutdownACKChunk as Schema_ShutdownACKChunk
from pcapkit.protocols.transport.sctp.schema import ShutdownChunk as Schema_ShutdownChunk
from pcapkit.protocols.transport.sctp.schema import \
    ShutdownCompleteChunk as Schema_ShutdownCompleteChunk
from pcapkit.protocols.transport.sctp.schema import StaleCookieCause as Schema_StaleCookieCause
from pcapkit.protocols.transport.sctp.schema import \
    StateCookieParameter as Schema_StateCookieParameter
from pcapkit.protocols.transport.sctp.schema import \
    SupportedAddressTypesParameter as Schema_SupportedAddressTypesParameter
from pcapkit.protocols.transport.sctp.schema import \
    SupportedExtensionsParameter as Schema_SupportedExtensionsParameter
from pcapkit.protocols.transport.sctp.schema import UnknownCause as Schema_UnknownCause
from pcapkit.protocols.transport.sctp.schema import UnknownChunk as Schema_UnknownChunk
from pcapkit.protocols.transport.sctp.schema import UnknownParameter as Schema_UnknownParameter
from pcapkit.protocols.transport.sctp.schema import \
    UnrecognizedChunkTypeCause as Schema_UnrecognizedChunkTypeCause
from pcapkit.protocols.transport.sctp.schema import \
    UnrecognizedParameter as Schema_UnrecognizedParameter
from pcapkit.protocols.transport.sctp.schema import \
    UnrecognizedParametersCause as Schema_UnrecognizedParametersCause
from pcapkit.protocols.transport.sctp.schema import \
    UnresolvableAddressCause as Schema_UnresolvableAddressCause
from pcapkit.protocols.transport.sctp.schema import \
    UserInitiatedAbortCause as Schema_UserInitiatedAbortCause
from pcapkit.protocols.transport.sctp.schema import keep_raw, padded_length, reported_octets
from pcapkit.protocols.transport.transport import Transport
from pcapkit.utilities.conformance import engine_verdict
from pcapkit.utilities.contextvars import frame_depth
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.functools import keyword_aliases
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import (Any, Callable, ClassVar, DefaultDict, Iterable, Literal, Mapping, Optional,
                        Sequence, Type, TypeVar)

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    from pcapkit.const.reg.apptype import AppType as Enum_AppType
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.protocol import Layer, ProtocolBase, ProtocolName
    from pcapkit.protocols.transport.sctp.schema import Chunk as Schema_Chunk
    from pcapkit.protocols.transport.sctp.schema import ErrorCause as Schema_ErrorCause
    from pcapkit.protocols.transport.sctp.schema import Parameter as Schema_Parameter

    Chunks = OrderedMultiDict[Enum_Chunk, Data_Chunk]
    Parameters = OrderedMultiDict[Enum_Parameter, Data_Parameter]
    Causes = OrderedMultiDict[Enum_CauseCode, Data_ErrorCause]

    Data_T = TypeVar('Data_T', bound=Data)
    Schema_T = TypeVar('Schema_T', bound=Schema)
    List_T = TypeVar('List_T', bound=list)
    Items_T = TypeVar('Items_T', bound=OrderedMultiDict)

    ChunkParser = Callable[[Schema_Chunk, NamedArg(Chunks, 'chunks')], Data_Chunk]
    ChunkConstructor = Callable[[Enum_Chunk, DefaultArg(Optional[Data_Chunk]),
                                 KwArg(Any)], Schema_Chunk]

    ParameterParser = Callable[[Schema_Parameter,
                                NamedArg(Parameters, 'parameters')], Data_Parameter]
    ParameterConstructor = Callable[[Enum_Parameter, DefaultArg(Optional[Data_Parameter]),
                                    KwArg(Any)], Schema_Parameter]

    CauseParser = Callable[[Schema_ErrorCause, NamedArg(Causes, 'causes')], Data_ErrorCause]
    CauseConstructor = Callable[[Enum_CauseCode, DefaultArg(Optional[Data_ErrorCause]),
                                KwArg(Any)], Schema_ErrorCause]

__all__ = ['SCTP']


def _keep_padding(schema: 'Schema', data: 'Data_T') -> 'Data_T':
    """Keep a chunk's, parameter's or cause's non-zero trailing padding.

    Args:
        schema: Parsed schema.
        data: Data model read from ``schema``.

    Returns:
        ``data``, with a ``padding`` attribute holding the trailing padding as
        captured if it is not what a fresh build writes: all zeros
        (:issue:`1223`), and as many as the ``length`` calls for. A final chunk
        may arrive with fewer, or none (:issue:`1474`), in which case
        ``padding`` holds the octets that were there, possibly ``b''``.
        :func:`_restore_padding` writes it back.

    """
    padding = schema.__dict__.get('padding')
    if isinstance(padding, bytes) and (any(padding) or len(padding) < _padding_width(schema)):
        data.__update__([('padding', padding)])
    return data


def _padding_width(schema: 'Schema') -> 'int':
    """Number of padding octets a fresh build writes in ``schema``'s ``padding``.

    Args:
        schema: Chunk, parameter or error cause schema with a ``padding`` field.

    Returns:
        The octets that field takes for ``schema``'s values: those that round its
        ``length`` up to a multiple of four (:rfc:`9260#section-3.2`), or none in
        a chunk whose last parameter or cause carries them, see
        :func:`~pcapkit.protocols.transport.sctp.schema.raw_padding_length`. The
        ``__padding__`` width :func:`_restore_padding` records on a rebuilt
        schema is left out, as a fresh build has none, so a rebuild's data keeps
        the padding its parse kept (:issue:`3341`).

    """
    return schema.__fields__['padding'](dict(schema.__dict__, __padding__=None)).length


def _keep_read(schema: 'Schema', data: 'Data_T') -> 'Data_T':
    """Keep what a chunk's, parameter's or cause's rebuild needs of how it was read.

    Args:
        schema: Parsed chunk, parameter or cause schema.
        data: Data model read from ``schema``.

    Returns:
        ``data``, holding the octets its Length declares where they disagree
        with its fields, through
        :func:`~pcapkit.corekit.schema.declared_length.keep_declared`, or its
        padding as :func:`_keep_padding` keeps it, with the octets
        :func:`~pcapkit.protocols.transport.sctp.schema.reported_octets` gives
        a chunk whose list was kept raw around an item it reported
        (:issue:`3350`).

    .. versionadded:: 1.10.0

    """
    declared = declared_octets(schema, padded_length)
    if declared is None:
        return keep_declared(_keep_padding(schema, data), reported_octets(schema))
    return keep_declared(data, declared)


def _restore_padding(data: 'Optional[Data]', schema: 'Schema_T') -> 'Schema_T':
    """Write back the trailing padding :func:`_keep_padding` kept, if any.

    Args:
        data: Data model the schema was made from, if any.
        schema: Constructed schema.

    Returns:
        ``schema``, with its padding set from ``data``. Padding kept shorter
        than ``length`` calls for also sets the schema's ``__padding__`` to its
        width, which :func:`~pcapkit.protocols.transport.sctp.schema.padding_length`
        packs to rather than zero-filling the octets that were never captured
        (:issue:`1474`).

    """
    padding = getattr(data, 'padding', None)
    if isinstance(padding, bytes) and 'padding' in schema.__fields__:
        schema.padding = padding
        if len(padding) < _padding_width(schema):
            schema.__dict__['__padding__'] = len(padding)
    return schema


def _last_item_only(schemas: 'List_T') -> 'List_T':
    """Drop the short-padding record from every item but the last.

    Args:
        schemas: Constructed chunk, parameter or cause list.

    Returns:
        ``schemas``, in which only the last item may keep the ``__padding__``
        width :func:`_restore_padding` set. Only the end of a packet may be
        short of its padding (:issue:`1474`); a short record on any earlier
        item -- from an edited ``info``, say -- would misalign everything after
        it, so that item packs to the full width, its ``padding`` octets
        zero-filled to it. The same goes for the parameters or causes nested in
        an earlier chunk, whose last item ends that chunk rather than the packet.

    """
    for schema in schemas[:-1]:
        _drop_padding_record(schema)
    return schemas


def _drop_padding_record(schema: 'Schema | bytes') -> 'None':
    """Drop ``schema``'s short-padding record, and its nested items' too.

    Args:
        schema: Chunk, parameter or cause that does not end the packet.

    """
    if not isinstance(schema, Schema):
        return
    if schema.__dict__.pop('__padding__', None) is not None:
        schema.__updated__ = True
    for name in ('parameters', 'error'):
        nested = schema.__dict__.get(name)
        if isinstance(nested, list):
            for item in nested:
                _drop_padding_record(item)


def _read_nested(schema: 'Schema', name: 'str',
                 reader: 'Callable[[list[Any]], Items_T]') -> 'Items_T | bytes':
    """Read a chunk's parameter or error cause list, or keep it raw.

    Args:
        schema: Parsed chunk schema.
        name: Name of its list field, ``parameters`` or ``error``.
        reader: Reader of the list's parsed items.

    Returns:
        What ``reader`` reads of the items, or the octets of the parameter area
        where the list is kept raw: where
        :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField` kept
        it so, or where ``reader`` refuses an item with a
        :exc:`~pcapkit.utilities.exceptions.ProtocolError`, which
        :func:`~pcapkit.protocols.transport.sctp.schema.keep_raw` then keeps it
        as (:issue:`3221`).

    """
    items = cast('list[Any]', getattr(schema, name))
    if not all(isinstance(item, Schema) for item in items):
        return b''.join(items)
    try:
        # NOTE: A refused item keeps the list raw below, so its error is quiet.
        with CaughtByCaller(ProtocolError):
            return reader(items)
    except ProtocolError:
        return keep_raw(schema, name)


def _cover(layer: 'SCTP', octets: 'bytes', schema: 'Schema_SCTP',  # pylint: disable=unused-argument
           context: 'Context') -> 'Cover | ChecksumStatus':
    """Give the octets the checksum covers.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
        where the header records a cut, as
        :func:`~pcapkit.corekit.schema.short_read.record_frame_cut` records one
        on the trailer of a packet running to the end of a frame the capture
        cut short, and as a rebuild of it replays; otherwise the octets of the
        packet, to the length the enclosing layer gives it, so that a cut
        packet's checksum is reported truncated rather than wrong.

    """
    if record_frame_cut(schema) is not None:
        return ChecksumStatus.TRUNCATED
    return Cover(octets, {'length': context.length})


class SCTP(Transport[Data_SCTP, Schema_SCTP],
           schema=Schema_SCTP, data=Data_SCTP):
    """This class implements Stream Control Transmission Protocol.

    Unlike :class:`~pcapkit.protocols.transport.tcp.protocol.TCP` and
    :class:`~pcapkit.protocols.transport.udp.protocol.UDP`, SCTP dispatches the next
    layer on the *payload protocol identifier* (PPID) of its first DATA or I-DATA
    chunk, not on a port, so :attr:`self.__proto__ <SCTP.__proto__>` is keyed by
    PPID and populated through :meth:`SCTP.register`::

       >>> from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
       >>> SCTP.register(PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NG_Application_Protocol, NGAP)
       >>> SCTP.register(60, NGAP)  # equivalent, PPID given as a plain integer

    By default, the PPIDs of the 3GPP and O-RAN application protocols are registered
    to the members of :class:`~pcapkit.protocols.application.ap.protocol.AP`, as its
    module lists them -- 60 (``PayloadProtocolIdentifier_3GPP_NG_Application_Protocol``)
    to :class:`~pcapkit.protocols.application.ngap.protocol.NGAP` among them -- the
    PPIDs IANA registers for a protocol over DTLS over SCTP (:rfc:`6083`) to
    :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` -- 47, Diameter
    (:rfc:`6733#section-2.1.1`), and 66 to 69, NGAP, XnAP, F1AP and E1AP -- and
    those of the RFC-specified payload protocols to their dissectors: 9 to
    :class:`~pcapkit.protocols.application.tali.protocol.TALI`, 11 and 12 to
    :class:`~pcapkit.protocols.application.asap.protocol.ASAP` and
    :class:`~pcapkit.protocols.application.enrp.protocol.ENRP`, 15 to
    :class:`~pcapkit.protocols.application.simco.protocol.SIMCO`, 16 and 17 to
    :class:`~pcapkit.protocols.application.ddp.protocol.DDP`, 21 to 23 to
    :class:`~pcapkit.protocols.application.forces.protocol.ForCES`, and 63 to
    :class:`~pcapkit.protocols.application.http.protocol.HTTP`. Every other PPID
    resolves to :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

    The user message of an over-DTLS PPID is a DTLS record (:rfc:`6083#section-4.1`).
    A cleartext one, a handshake included, decodes as it does over UDP, and a
    protected one, ``application_data`` included, keeps its content as ciphertext, so
    no PPID 66 payload is read as NGAP. A record SCTP fragments across DATA or I-DATA
    chunks stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw` in the frame:
    ``Extractor(fin, reassembly=['sctp'])`` reassembles it, and
    :func:`~pcapkit.foundation.analysis.sctp.sctp_message` decodes it.

    The SCTP chunks it parses, by :class:`pcapkit.const.sctp.chunk.Chunk` type:

    .. list-table::
       :header-rows: 1

       * - Chunk Type
         - Chunk Parser
         - Chunk Constructor
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Payload_Data`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_data`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_data`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Initiation`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_init`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_init`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Initiation_Acknowledgement`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_init_ack`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_init_ack`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Selective_Acknowledgement`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_sack`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_sack`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Heartbeat_Request`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_heartbeat`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_heartbeat`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Heartbeat_Acknowledgement`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_heartbeat_ack`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_heartbeat_ack`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Abort`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_abort`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_abort`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Shutdown`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_shutdown`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_shutdown`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Shutdown_Acknowledgement`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_shutdown_ack`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_shutdown_ack`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Operation_Error`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_error`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_error`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.State_Cookie`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_cookie_echo`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_cookie_echo`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Cookie_Acknowledgement`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_cookie_ack`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_cookie_ack`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Shutdown_Complete`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_shutdown_complete`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_shutdown_complete`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Payload_Data_supporting_Interleaving`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_i_data`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_i_data`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Padding_Chunk`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_pad`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_pad`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.Forward_TSN`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_forward_tsn`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_forward_tsn`
       * - :attr:`~pcapkit.const.sctp.chunk.Chunk.I_FORWARD_TSN`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_i_forward_tsn`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_chunk_i_forward_tsn`

    Any other chunk type -- unassigned, reserved, or defined by an SCTP
    extension that :mod:`pcapkit` does not implement -- falls through to
    :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_donone`, which
    records the chunk's raw flags and value verbatim rather than raising.

    The chunk parameters it parses, by
    :class:`pcapkit.const.sctp.parameter.Parameter` type:

    .. list-table::
       :header-rows: 1

       * - Parameter Type
         - Parameter Parser
         - Parameter Constructor
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Heartbeat_Info`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_hbinfo`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_hbinfo`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.IPv4_Address`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_ipv4`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_ipv4`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.IPv6_Address`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_ipv6`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_ipv6`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.State_Cookie`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_cookie`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_cookie`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Unrecognized_Parameter`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_unrecognized`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_unrecognized`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Cookie_Preservative`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_preservative`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_preservative`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Host_Name_Address`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_hostname`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_hostname`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Supported_Address_Types`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_addrtypes`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_addrtypes`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Padding`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_pad`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_pad`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Supported_Extensions`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_extensions`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_extensions`
       * - :attr:`~pcapkit.const.sctp.parameter.Parameter.Forward_TSN_supported`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_param_forward_tsn_supported`
         - :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._make_param_forward_tsn_supported`

    It parses every error cause :rfc:`9260#section-3.3.10` defines, by
    :class:`pcapkit.const.sctp.cause_code.CauseCode` code, as mapped in
    :attr:`self.__cause__ <SCTP.__cause__>`. Any other code falls through to
    :meth:`~pcapkit.protocols.transport.sctp.protocol.SCTP._read_cause_donone`.

    .. versionadded:: 1.5.0

    .. versionchanged:: 1.6.0

       * :meth:`make` and the chunk, parameter and error cause makers raise
         :exc:`~pcapkit.utilities.exceptions.ProtocolError` for an integer field
         given a value its width cannot hold, a length included, rather than
         writing its low bits or raising a
         :exc:`~pcapkit.utilities.exceptions.FieldValueError` or a bare
         :exc:`ValueError`, and for a checksum that is not four octets, rather
         than padding or cutting it (:issue:`2614`).
       * A packet the capture cut short of the length an enclosing layer
         declares, such as an IPv4 Total Length, rebuilds through
         :meth:`~pcapkit.protocols.transport.transport.Transport.from_data` as
         captured, where it lost the octets after its last whole chunk
         (:issue:`2673`).
       * The type of each chunk given to :meth:`make`, the type of each
         parameter and the code of each error cause given to a chunk maker,
         and each enumeration field of the chunk, parameter and error cause
         makers -- a DATA chunk's payload protocol identifier, and the
         parameter types listed by a supported address types parameter or a
         missing mandatory parameter cause -- take a member or an
         :class:`int` code, resolved with the enumeration's ``get``, and a
         code no member holds is written as given; a name, a :obj:`bool` for a
         field wider than one bit, or a code the field cannot carry raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError` (:issue:`2594`).
       * A parameter or an error cause given to a chunk maker as empty raw
         octets, which hold no type or code, raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather than an
         :exc:`AttributeError` (:issue:`2723`).

    .. versionchanged:: 1.7.0

       The I-DATA and I-FORWARD-TSN chunks of :rfc:`8260`, the FORWARD TSN
       chunk and Forward-TSN-Supported parameter of :rfc:`3758`, the PAD chunk
       and padding parameter of :rfc:`4820` and the supported extensions
       parameter of :rfc:`5061` are dissected, where each parsed as an unknown
       chunk or parameter, and the first DATA or I-DATA chunk, rather than the
       first DATA chunk, picks the next layer (:issue:`2811`).

    .. versionchanged:: 1.10.0

       * A DATA chunk with no user data, its Length ``16``, or an I-DATA chunk
         with none, its Length ``20``, is dissected with ``data`` empty and
         rebuilds as received, where the packet's SCTP layer fell back to
         :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`3215`).
       * A supported address types parameter or a missing mandatory parameter
         cause whose Length leaves part of a two-octet type keeps its chunk's
         list raw, and a SACK chunk whose Length leaves part of a duplicate
         TSN is refused with a
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, where each raised
         a :exc:`~pcapkit.utilities.exceptions.FieldValueError` (:issue:`3225`).

    .. versionchanged:: 1.11.0

       PPIDs 47 and 66 to 69 dispatch to
       :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`. PPID 66 was
       registered to :class:`~pcapkit.protocols.application.ngap.protocol.NGAP`, and
       every one of them fell back to
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`2971`).

    .. versionchanged:: 1.12.0

       PPID 9 dispatches to :class:`~pcapkit.protocols.application.tali.protocol.TALI`,
       which picks :class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1` or
       :class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2`, 11 and 12 to
       :class:`~pcapkit.protocols.application.asap.protocol.ASAP` and
       :class:`~pcapkit.protocols.application.enrp.protocol.ENRP`, 15 to
       :class:`~pcapkit.protocols.application.simco.protocol.SIMCO`, 16 and 17 to
       :class:`~pcapkit.protocols.application.ddp.protocol.DDP`, 21 to 23 to
       :class:`~pcapkit.protocols.application.forces.protocol.ForCES`, and 63, which
       IANA registers as HTTP/SCTP with Michael Tuexen as its reference, to
       :class:`~pcapkit.protocols.application.http.protocol.HTTP`, whose base picks
       HTTP/1.* or HTTP/2 by content as it does at TCP port 80, where each fell
       back to :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`3010`).

       PPIDs 18 to 20, 25, 27, 31, 42 to 44, 58, 61, 62, 64 and 70 to 72 dispatch to
       the members of :class:`~pcapkit.protocols.application.ap.protocol.AP` that
       :class:`~pcapkit.protocols.application.ngap.protocol.NGAP` joins, where each
       fell back to :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`3012`).

    .. versionchanged:: 1.12.1

       A header refused reports none of its chunks' warnings (:issue:`3895`).

    .. versionchanged:: 1.13.0

       The checksum is declared as :attr:`__checksum__`: a parse records its
       ``checksum_status`` under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`,
       and a construction computes it only under
       :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`. A packet the capture
       cut short of its frame, or of the length an enclosing layer declares,
       records the cut, so its rebuild reads truncated too (:issue:`3949`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the packet declares, the CRC32c of :rfc:`9260#section-6.8`,
    #: reported truncated where the capture cut the packet, rebuilt or not.
    __checksum__ = Checksum(field='chksum', algorithm=Algorithm(verify=verify_sctp, compute=sctp_checksum),
                            read=_cover)

    #: Payload of the packet, i.e. the user data of the first DATA or I-DATA
    #: chunk found in the packet, as located by :meth:`self.read <SCTP.read>`.
    _payload = b''  # type: bytes

    #: Payload protocol identifier of the first DATA or I-DATA chunk found in
    #: the packet.
    _ppid = None  # type: Optional[Enum_PayloadProtocolIdentifier]

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.transport.sctp.protocol.SCTP._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`.
    #:
    #: Important:
    #:    Keyed by the DATA or I-DATA chunk's *payload protocol identifier*
    #:    (PPID), **not** by port number as in
    #:    :class:`~pcapkit.protocols.transport.tcp.protocol.TCP` and
    #:    :class:`~pcapkit.protocols.transport.udp.protocol.UDP`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            Enum_PayloadProtocolIdentifier.TALI: ModuleDescriptor('pcapkit.protocols.application.tali.protocol', 'TALI'),  # TALI
            Enum_PayloadProtocolIdentifier.ASAP: ModuleDescriptor('pcapkit.protocols.application.asap.protocol', 'ASAP'),  # ASAP
            Enum_PayloadProtocolIdentifier.ENRP: ModuleDescriptor('pcapkit.protocols.application.enrp.protocol', 'ENRP'),  # ENRP
            Enum_PayloadProtocolIdentifier.SIMCO_draft_kiesel_midcom_simco_sctp_00_txt: ModuleDescriptor('pcapkit.protocols.application.simco.protocol', 'SIMCO'),  # SIMCO
            Enum_PayloadProtocolIdentifier.DDP_Segment_Chunk: ModuleDescriptor('pcapkit.protocols.application.ddp.protocol', 'DDP'),  # DDP Segment Chunk
            Enum_PayloadProtocolIdentifier.DDP_Stream_Session_Control: ModuleDescriptor('pcapkit.protocols.application.ddp.protocol', 'DDP'),  # DDP Stream Session Control
            Enum_PayloadProtocolIdentifier.S1_Application_Protocol: ModuleDescriptor('pcapkit.protocols.application.s1ap.protocol', 'S1AP'),  # S1AP
            Enum_PayloadProtocolIdentifier.RUA: ModuleDescriptor('pcapkit.protocols.application.rua.protocol', 'RUA'),  # RUA
            Enum_PayloadProtocolIdentifier.HNBAP: ModuleDescriptor('pcapkit.protocols.application.hnbap.protocol', 'HNBAP'),  # HNBAP
            Enum_PayloadProtocolIdentifier.ForCES_HP: ModuleDescriptor('pcapkit.protocols.application.forces.protocol', 'ForCES'),  # ForCES-HP
            Enum_PayloadProtocolIdentifier.ForCES_MP: ModuleDescriptor('pcapkit.protocols.application.forces.protocol', 'ForCES'),  # ForCES-MP
            Enum_PayloadProtocolIdentifier.ForCES_LP: ModuleDescriptor('pcapkit.protocols.application.forces.protocol', 'ForCES'),  # ForCES-LP
            Enum_PayloadProtocolIdentifier.NBAP: ModuleDescriptor('pcapkit.protocols.application.nbap.protocol', 'NBAP'),  # NBAP
            Enum_PayloadProtocolIdentifier.X2AP: ModuleDescriptor('pcapkit.protocols.application.x2ap.protocol', 'X2AP'),  # X2AP
            Enum_PayloadProtocolIdentifier.Service_Area_Broadcast_Protocol: ModuleDescriptor('pcapkit.protocols.application.sabp.protocol', 'SABP'),  # SABP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_RNA: ModuleDescriptor('pcapkit.protocols.application.rna.protocol', 'RNA'),  # RNA
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_M2AP: ModuleDescriptor('pcapkit.protocols.application.m2ap.protocol', 'M2AP'),  # M2AP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_M3AP: ModuleDescriptor('pcapkit.protocols.application.m3ap.protocol', 'M3AP'),  # M3AP
            # An over-DTLS PPID names the protocol a DTLS record protects (RFC 6083,
            # section 4.3), so DTLS parses the record and keeps that PDU as ciphertext.
            Enum_PayloadProtocolIdentifier.Diameter_in_a_DTLS_SCTP_DATA_chunk: ModuleDescriptor('pcapkit.protocols.application.dtls.protocol', 'DTLS'),  # Diameter over DTLS
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_XwAP: ModuleDescriptor('pcapkit.protocols.application.xwap.protocol', 'XwAP'),  # XwAP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NG_Application_Protocol: ModuleDescriptor('pcapkit.protocols.application.ngap.protocol', 'NGAP'),  # NGAP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_Xn_Application_Protocol: ModuleDescriptor('pcapkit.protocols.application.xnap.protocol', 'XnAP'),  # XnAP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_F1_Application_Protocol: ModuleDescriptor('pcapkit.protocols.application.f1ap.protocol', 'F1AP'),  # F1AP
            # IANA registers PPID 63 as HTTP/SCTP, its reference Michael Tuexen; the HTTP
            # base picks HTTP/1.* or HTTP/2 by content, as it serves TCP port 80 alike.
            Enum_PayloadProtocolIdentifier.HTTP_SCTP: ModuleDescriptor('pcapkit.protocols.application.http.protocol', 'HTTP'),  # HTTP/SCTP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_E1_Application_Protocol: ModuleDescriptor('pcapkit.protocols.application.e1ap.protocol', 'E1AP'),  # E1AP
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_NGAP_over_DTLS_over_SCTP: ModuleDescriptor('pcapkit.protocols.application.dtls.protocol', 'DTLS'),  # NGAP over DTLS
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_XnAP_over_DTLS_over_SCTP: ModuleDescriptor('pcapkit.protocols.application.dtls.protocol', 'DTLS'),  # XnAP over DTLS
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_F1AP_over_DTLS_over_SCTP: ModuleDescriptor('pcapkit.protocols.application.dtls.protocol', 'DTLS'),  # F1AP over DTLS
            Enum_PayloadProtocolIdentifier.PayloadProtocolIdentifier_3GPP_E1AP_over_DTLS_over_SCTP: ModuleDescriptor('pcapkit.protocols.application.dtls.protocol', 'DTLS'),  # E1AP over DTLS
            Enum_PayloadProtocolIdentifier.E2_CP: ModuleDescriptor('pcapkit.protocols.application.e2ap.protocol', 'E2AP'),  # E2-CP
            Enum_PayloadProtocolIdentifier.O_RAN_D2: ModuleDescriptor('pcapkit.protocols.application.e2ap.protocol', 'E2AP'),  # O-RAN D2
            Enum_PayloadProtocolIdentifier.E2_DU: ModuleDescriptor('pcapkit.protocols.application.e2ap.protocol', 'E2AP'),  # E2-DU
        },
    )  # type: DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: Width in bits of the Payload Protocol Identifier a bare :class:`int` key of
    #: :attr:`__proto__` is read from (:rfc:`9260#section-3.3.1`), against which a
    #: registrar checks one (:issue:`3777`).
    __proto_bits__: 'ClassVar[int]' = 32

    #: What :attr:`__proto__` is keyed by -- the enum a key must be a member of,
    #: and whether a bare :class:`int` is valid too. Read by
    #: :func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code`
    #: to check a ``code=`` key as
    #: :func:`~pcapkit.foundation.registry.protocols.transport.register_sctp` checks
    #: its own; a bare :class:`int` is a PPID (:issue:`2268`).
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_PayloadProtocolIdentifier, True)

    #: Chunk type to method mapping, see :meth:`_read_sctp_chunks` and
    #: :meth:`_make_sctp_chunks`. A :class:`str` value names the methods
    #: ``_read_chunk_${name}`` and ``_make_chunk_${name}``, falling back to
    #: :meth:`_read_chunk_donone` and :meth:`_make_chunk_donone` when the class
    #: has no such method; any other value is a ``(parser, constructor)`` pair
    #: of callables.
    __chunk__ = collections.defaultdict(
        lambda: 'donone',
        {
            Enum_Chunk.Payload_Data: 'data',                          # [RFC 9260] DATA
            Enum_Chunk.Initiation: 'init',                            # [RFC 9260] INIT
            Enum_Chunk.Initiation_Acknowledgement: 'init_ack',        # [RFC 9260] INIT ACK
            Enum_Chunk.Selective_Acknowledgement: 'sack',             # [RFC 9260] SACK
            Enum_Chunk.Heartbeat_Request: 'heartbeat',                # [RFC 9260] HEARTBEAT
            Enum_Chunk.Heartbeat_Acknowledgement: 'heartbeat_ack',    # [RFC 9260] HEARTBEAT ACK
            Enum_Chunk.Abort: 'abort',                                # [RFC 9260] ABORT
            Enum_Chunk.Shutdown: 'shutdown',                          # [RFC 9260] SHUTDOWN
            Enum_Chunk.Shutdown_Acknowledgement: 'shutdown_ack',      # [RFC 9260] SHUTDOWN ACK
            Enum_Chunk.Operation_Error: 'error',                      # [RFC 9260] ERROR
            Enum_Chunk.State_Cookie: 'cookie_echo',                   # [RFC 9260] COOKIE ECHO
            Enum_Chunk.Cookie_Acknowledgement: 'cookie_ack',          # [RFC 9260] COOKIE ACK
            Enum_Chunk.Shutdown_Complete: 'shutdown_complete',        # [RFC 9260] SHUTDOWN COMPLETE
            Enum_Chunk.Payload_Data_supporting_Interleaving: 'i_data',  # [RFC 8260] I-DATA
            Enum_Chunk.Padding_Chunk: 'pad',                          # [RFC 4820] PAD
            Enum_Chunk.Forward_TSN: 'forward_tsn',                    # [RFC 3758] FORWARD TSN
            Enum_Chunk.I_FORWARD_TSN: 'i_forward_tsn',                # [RFC 8260] I-FORWARD-TSN
        },
    )  # type: DefaultDict[int, str | tuple[ChunkParser, ChunkConstructor]]

    #: Chunk parameter type to method mapping, see
    #: :meth:`_read_sctp_parameters` and :meth:`_make_sctp_parameters`. A
    #: :class:`str` value names the methods ``_read_param_${name}`` and
    #: ``_make_param_${name}``, falling back to :meth:`_read_param_donone` and
    #: :meth:`_make_param_donone` when the class has no such method; any other
    #: value is a ``(parser, constructor)`` pair of callables.
    __parameter__ = collections.defaultdict(
        lambda: 'donone',
        {
            Enum_Parameter.Heartbeat_Info: 'hbinfo',                  # [RFC 9260] Heartbeat Info
            Enum_Parameter.IPv4_Address: 'ipv4',                      # [RFC 9260] IPv4 Address
            Enum_Parameter.IPv6_Address: 'ipv6',                      # [RFC 9260] IPv6 Address
            Enum_Parameter.State_Cookie: 'cookie',                    # [RFC 9260] State Cookie
            Enum_Parameter.Unrecognized_Parameter: 'unrecognized',    # [RFC 9260] Unrecognized
            Enum_Parameter.Cookie_Preservative: 'preservative',       # [RFC 9260] Cookie Preservative
            Enum_Parameter.Host_Name_Address: 'hostname',             # [RFC 9260] Host Name Address
            Enum_Parameter.Supported_Address_Types: 'addrtypes',      # [RFC 9260] Supported Addr Types
            Enum_Parameter.Padding: 'pad',                            # [RFC 4820] Padding
            Enum_Parameter.Supported_Extensions: 'extensions',        # [RFC 5061] Supported Extensions
            Enum_Parameter.Forward_TSN_supported: 'forward_tsn_supported',  # [RFC 3758] Forward-TSN-Supported
        },
    )  # type: DefaultDict[int, str | tuple[ParameterParser, ParameterConstructor]]

    #: Error cause code to method mapping, see :meth:`_read_sctp_causes` and
    #: :meth:`_make_sctp_causes`. A :class:`str` value names the methods
    #: ``_read_cause_${name}`` and ``_make_cause_${name}``, falling back to
    #: :meth:`_read_cause_donone` and :meth:`_make_cause_donone` when the class
    #: has no such method; any other value is a ``(parser, constructor)`` pair
    #: of callables.
    __cause__ = collections.defaultdict(
        lambda: 'donone',
        {
            Enum_CauseCode.Invalid_Stream_Identifier: 'invalid_stream',
            Enum_CauseCode.Missing_Mandatory_Parameter: 'missing_param',
            Enum_CauseCode.Stale_Cookie: 'stale_cookie',
            Enum_CauseCode.Out_of_Resource: 'out_of_resource',
            Enum_CauseCode.Unresolvable_Address: 'unresolvable_addr',
            Enum_CauseCode.Unrecognized_Chunk_Type: 'unrecognized_chunk',
            Enum_CauseCode.Invalid_Mandatory_Parameter: 'invalid_param',
            Enum_CauseCode.Unrecognized_Parameters: 'unrecognized_params',
            Enum_CauseCode.No_User_Data: 'no_user_data',
            Enum_CauseCode.Cookie_Received_While_Shutting_Down: 'cookie_shutdown',
            Enum_CauseCode.Restart_of_an_Association_with_New_Addresses: 'restart_addr',
            Enum_CauseCode.User_Initiated_Abort: 'user_abort',
            Enum_CauseCode.Protocol_Violation: 'protocol_violation',
        },
    )  # type: DefaultDict[int, str | tuple[CauseParser, CauseConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Stream Control Transmission Protocol"]':
        """Name of current protocol."""
        return 'Stream Control Transmission Protocol'

    @property
    def length(self) -> 'Literal[12]':
        """Header length of current protocol, i.e. the SCTP common header."""
        return 12

    @property
    def src(self) -> 'Enum_AppType':
        """Source port."""
        return self._info.srcport

    @property
    def dst(self) -> 'Enum_AppType':
        """Destination port."""
        return self._info.dstport

    @property
    def ppid(self) -> 'Optional[Enum_PayloadProtocolIdentifier]':
        """Payload protocol identifier of the first DATA or I-DATA chunk of the packet.

        Returns:
            The PPID used to dispatch the next layer, or :obj:`None` if the
            packet carries neither chunk, or if that chunk is an I-DATA chunk
            of a later fragment, which carries a fragment sequence number in
            its place (:rfc:`8260#section-2.1`).

        """
        return self._ppid

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SCTP':  # pylint: disable=unused-argument
        """Read Stream Control Transmission Protocol (SCTP).

        Structure of SCTP common header [:rfc:`9260`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Source Port Number       |    Destination Port Number    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Verification Tag                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Checksum                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Chunk #1                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                              ...                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Chunk #n                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        sctp = Data_SCTP(
            srcport=schema.srcport,
            dstport=schema.dstport,
            vtag=schema.vtag,
            chksum=schema.chksum,
            chunks=self._read_sctp_chunks(),
        )

        # NOTE: No length field tells octets after the last whole chunk from a cut chunk, so
        # they are kept as captured rather than rejected (#1468).
        if schema.trailer:
            sctp.__update__([
                ('trailer', schema.trailer),
            ])

        # NOTE: The first DATA or I-DATA chunk's payload protocol identifier, not a port, picks
        # the next layer; further bundled ones stay recorded in the chunk list.
        self._ppid = None
        self._payload = b''
        for chunk in schema.chunks:
            if chunk.type in (Enum_Chunk.Payload_Data,
                              Enum_Chunk.Payload_Data_supporting_Interleaving):
                chunk = cast('Schema_DATAChunk | Schema_IDATAChunk', chunk)
                self._ppid = chunk.ppid
                self._payload = chunk.data
                break

        # NOTE: A chunk the data ends inside goes to the trailer, which records no cut (#2711), so a
        # packet short of its given length records it there, keeping the chunk list's own (#3949).
        if sum(map(len, schema.__buffer__.values())) < length:
            record_cut(schema, 'trailer', len(schema.__buffer__['trailer']),
                       cause='declared' if frame_depth.get() else 'capture')

        verify_declared(self, sctp, Context(length=length))
        return self._decode_next_layer(sctp, self._ppid, len(self._payload))

    def make(self, *,
             srcport: 'Enum_AppType | int' = 0,
             dstport: 'Enum_AppType | int' = 0,
             vtag: 'int' = 0,
             chksum: 'Optional[bytes]' = None,
             chunks: 'Optional[list[Schema_Chunk | tuple[Enum_Chunk | int, dict[str, Any]] | bytes] | Chunks]' = None,  # pylint: disable=line-too-long
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_SCTP':
        """Make (construct) packet data.

        Args:
            srcport: Source port.
            dstport: Destination port.
            vtag: Verification tag.
            chksum: Checksum, four octets, kept as given, zeros too; computed
                where omitted, under ``PCAPKIT_CHECKSUM_COMPUTE``, as the CRC32c
                of :rfc:`9260#section-6.8`, and zeros otherwise.
            chunks: SCTP chunks.
            trailer: Octets after the last chunk, written as is and covered by
                the computed checksum.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``srcport`` or ``dstport`` is a :obj:`bool`
                (:issue:`2287`), ``vtag`` does not fit 32 bits, ``chksum`` is
                not four octets, a chunk's type is a name, a :obj:`bool`, or a
                code the 8-bit type field cannot carry (:issue:`2594`), or a
                chunk maker rejects its chunk; or if a chunk's reserved bit is
                set, unless the engine :data:`~pcapkit.utilities.config.MIMIC`
                names accepts it (:ref:`mimic-mode-sctp`, :issue:`4323`).

        Note:
            There is no ``payload`` argument: SCTP carries its user data in the
            ``data`` field of a DATA or I-DATA chunk, so the payload is supplied
            as part of that chunk.

        """
        if chunks is not None:
            chunks_value = self._make_sctp_chunks(chunks)
        else:
            chunks_value = []

        schema = Schema_SCTP(
            srcport=self._make_port(srcport, Enum_TransportProtocol.sctp),
            dstport=self._make_port(dstport, Enum_TransportProtocol.sctp),
            vtag=self._make_uint(vtag, bits=32, name='verification tag'),
            chksum=b'\x00\x00\x00\x00' if chksum is None else self._make_octets(chksum, size=4, name='checksum'),
            chunks=chunks_value,
            trailer=trailer,
        )

        compute_declared(self, schema, chksum)
        return schema

    @classmethod
    def analyze(cls, ppid: 'Optional[Enum_PayloadProtocolIdentifier | int]', payload: 'bytes', /, *,  # type: ignore[override] # pylint: disable=arguments-renamed,line-too-long
                layer: 'Layer | str | None' = None,
                protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = None,
                context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                ) -> 'ProtocolBase':
        """Analyse packet payload.

        Args:
            ppid: Payload protocol identifier of the DATA or I-DATA chunk
                carrying ``payload``, as :attr:`ppid` reads it off a parsed
                packet. An :obj:`int` is resolved to that member, as a frame
                resolves the field; one that is no PPID, a :obj:`bool` or a
                code outside 32 bits, is looked up as given.
            payload: Packet payload, that chunk's user data.
            layer: As :meth:`Protocol.analyze
                <pcapkit.protocols.protocol.Protocol.analyze>`.
            protocol: As :meth:`Protocol.analyze
                <pcapkit.protocols.protocol.Protocol.analyze>`.
            context: As :meth:`Protocol.analyze
                <pcapkit.protocols.protocol.Protocol.analyze>`.

        Returns:
            Parsed payload as a :class:`~pcapkit.protocols.protocol.ProtocolBase`
            instance, looked up by ``ppid`` as :meth:`_decode_next_layer` looks a
            frame's next layer up. A payload that fails to parse is kept as
            :meth:`Protocol.analyze <pcapkit.protocols.protocol.Protocol.analyze>`
            keeps one, its ``protocol`` the PPID looked up, as a frame's fallback
            records the PPID it arrived with. An empty payload is
            :class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload`, and one
            past a stop this class meets is ``Raw``, as in a frame.

        Important:
            This bypasses :meth:`Transport.analyze
            <pcapkit.protocols.transport.transport.Transport.analyze>`, which looks
            a payload up by port, since :attr:`self.__proto__ <SCTP.__proto__>` is
            keyed by PPID.

        Raises:
            FormatError: If ``layer`` names no layer.
            RegistryError: If ``protocol`` is no protocol name, class or instance.

        .. versionchanged:: 1.8.0

           Takes the PPID rather than the port pair :meth:`Transport.analyze
           <pcapkit.protocols.transport.transport.Transport.analyze>` takes, whose
           ports it looked up as PPIDs (:issue:`3068`). ``ppid`` and ``payload``
           are positional-only, and the keywords are ``layer``, ``protocol`` and
           ``context``, as for :meth:`Protocol.analyze
           <pcapkit.protocols.protocol.Protocol.analyze>` (:issue:`2840`).

        .. versionchanged:: 1.11.0

           An :obj:`int` ``ppid`` is resolved to its
           :class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`
           member, as a frame's is, so a payload that fails to parse records the
           member and DTLS reads the user message as an SCTP frame's; the
           :obj:`int` was handed on as given (:issue:`3581`).

        .. versionchanged:: 1.13.0

           ``layer`` and ``protocol`` are typed as for :meth:`Protocol.analyze
           <pcapkit.protocols.protocol.Protocol.analyze>` (:issue:`4456`).

        """
        # NOTE: A frame hands on its PPID as a member, which is how DTLS knows its carrier (#3581).
        if isinstance(ppid, int) and not isinstance(ppid, (bool, Enum_PayloadProtocolIdentifier)):
            try:
                ppid = Enum_PayloadProtocolIdentifier.get(ppid)
            except ValueError:  # outside 32 bits, so no PPID a frame carries: looked up as given
                pass
        klass = (cls._analyze_stop(layer, protocol)
                 or cls._dispatch_family(cls._lookup_next_layer(cls.__proto__, ppid),  # type: ignore[arg-type]
                                         payload, len(payload)))
        return cls._analyze_next_layer(klass, payload, ppid, layer=layer, protocol=protocol, context=context)

    @classmethod
    def register(cls, code: 'Enum_PayloadProtocolIdentifier | int', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':  # pylint: disable=line-too-long
        r"""Register a new protocol class for a payload protocol identifier.

        Notes:
            The fully qualified class name of the new protocol class
            should be ``{protocol.module}.{protocol.name}``.

        Arguments:
            code: payload protocol identifier (PPID), as in
                :class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Important:
            SCTP overrides :meth:`Transport.register
            <pcapkit.protocols.transport.transport.Transport.register>` because
            its :attr:`self.__proto__ <SCTP.__proto__>` registry is keyed by
            PPID rather than by port number.

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                class, or not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If this PPID is already
                registered and the incumbent differs from the replacement; the
                message names both. As with the port-keyed
                :meth:`Transport.register
                <pcapkit.protocols.transport.transport.Transport.register>` it
                overrides, an unresolved
                :class:`~pcapkit.corekit.module.ModuleDescriptor` incumbent
                counts as different from the class it names; handing back the
                stored entry, or a descriptor equal to it, is a silent no-op
                that keeps it, and handing back the descriptor a PPID shipped
                with restores that object, unresolved (:issue:`1504`).

        """
        incumbent = cls.__proto__.get(code)
        entry = cls._next_layer_entry(code, protocol)
        if entry is None:
            return
        if incumbent is not None and incumbent is not entry:
            warn(f'payload protocol identifier {code} already registered, overwriting '
                 f'{incumbent!r} with {entry!r}', RegistryWarning)
        cls.__proto__[code] = entry

    @classmethod
    def register_chunk(cls, code: 'Enum_Chunk', meth: 'str | tuple[ChunkParser, ChunkConstructor]') -> 'None':
        """Register a chunk parser.

        Args:
            code: SCTP chunk type.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct the chunk; see
                :attr:`__chunk__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. Re-registering
                the entry ``code`` shipped with is accepted like any other,
                so an override can be undone (:issue:`1362`, :issue:`1363`).

        """
        incumbent = cls.__chunk__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'chunk {code} already registered, overwriting', RegistryWarning)
        cls.__chunk__[code] = meth

    @classmethod
    def register_parameter(cls, code: 'Enum_Parameter', meth: 'str | tuple[ParameterParser, ParameterConstructor]') -> 'None':
        """Register a chunk parameter parser.

        Args:
            code: SCTP chunk parameter type.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct the parameter; see
                :attr:`__parameter__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. Re-registering
                the entry ``code`` shipped with is accepted like any other,
                so an override can be undone (:issue:`1362`, :issue:`1363`).

        """
        incumbent = cls.__parameter__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'parameter {code} already registered, overwriting', RegistryWarning)
        cls.__parameter__[code] = meth

    @classmethod
    def register_cause(cls, code: 'Enum_CauseCode', meth: 'str | tuple[CauseParser, CauseConstructor]') -> 'None':
        """Register an error cause parser.

        Args:
            code: SCTP error cause code.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct the cause; see
                :attr:`__cause__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. Re-registering
                the entry ``code`` shipped with is accepted like any other,
                so an override can be undone (:issue:`1362`, :issue:`1363`).

        """
        incumbent = cls.__cause__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'error cause {code} already registered, overwriting', RegistryWarning)
        cls.__cause__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.SCTP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: The fields of its data models a rebuild computes (:issue:`4409`).
    __rebuild_computed__ = {
        Data_SCTP: ('checksum_status',),
        # NOTE: An item's type is its code, given apart from its fields.
        Data_Chunk: ('type', 'length', 'padding'),
        Data_Parameter: ('type', 'length', 'padding'),
        Data_ErrorCause: ('code', 'length', 'padding'),
        Data_SACKChunk: ('num_gap_blocks', 'num_dup_tsn'),
        Data_MissingMandatoryParameterCause: ('num',),
    }

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    def __length_hint__(self) -> 'Literal[12]':
        """Return an estimated length for the object."""
        return 12

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_sctp_chunks(self) -> 'Chunks':
        """Read SCTP chunk list.

        Returns:
            Extracted SCTP chunks.

        Raises:
            ProtocolError: If a raw chunk given to :meth:`make` is not a whole
                chunk. Parsed, its octets would fall to the trailer rather than
                to the chunk list, so it is rejected (:issue:`1468`). On a
                construction, if a chunk's reserved bit is set, unless the engine
                :data:`~pcapkit.utilities.config.MIMIC` names accepts it
                (:ref:`mimic-mode-sctp`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a chunk's reserved bit
                is set, unless that engine accepts it.

        .. versionchanged:: 1.10.0

           A chunk whose Length disagrees with its fields, which the chunk list
           warns of, is read from its fields rather than refused, and its data
           keeps the octets the Length declares for the rebuild to write, through
           :func:`_keep_read` (:issue:`3258`).

        .. versionchanged:: 1.13.0

           A chunk's reserved bit set, in its flags (:rfc:`9260#section-3.2`), an
           I-DATA's Reserved (:rfc:`8260#section-2.1`) or an I-FORWARD-TSN entry's
           (:rfc:`8260#section-2.3.1`), is warned of, and refused on a
           construction (:issue:`4323`).

        """
        chunks = OrderedMultiDict()  # type: Chunks

        for schema in cast('list[Schema_Chunk | bytes]', self.__header__.chunks):
            if isinstance(schema, bytes):
                raise ProtocolError(f'{self.alias}: raw chunk {schema!r} runs past the end of '
                                    'the data, so it is not a whole chunk')

            code = schema.type
            name = self._lookup_registry(self.__chunk__, code)
            # NOTE: A chunk is a nested schema, so its reserved bits are checked here (#4323).
            check_rules(schema, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved),
                        tag=f'[Chunk {code}] ')

            if isinstance(name, str):
                meth_name = f'_read_chunk_{name}'
                meth = cast('ChunkParser',
                            getattr(self, meth_name, self._read_chunk_donone))
            else:
                meth = name[0]
            chunks.add(code, _keep_read(schema, meth(schema, chunks=chunks)))
        return chunks

    def _make_sctp_chunks(self, chunks: 'list[Schema_Chunk | tuple[Enum_Chunk | int, dict[str, Any]] | bytes] | Chunks') -> 'list[Schema_Chunk | bytes]':  # pylint: disable=line-too-long
        """Make chunks for SCTP.

        Args:
            chunks: SCTP chunks.

        Returns:
            Constructed chunk schemas.

        Raises:
            ProtocolError: On a construction, if a chunk's ``__declared__``
                octets read as other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            TypeError: If ``chunks`` is neither a :obj:`list` nor a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        Note:
            No alignment fix-up happens here, unlike
            :meth:`TCP._make_tcp_options
            <pcapkit.protocols.transport.tcp.protocol.TCP._make_tcp_options>`: every
            chunk pads itself to the four-byte boundary required by
            :rfc:`9260#section-3.2`. A chunk without a nested list carries its
            own trailing :class:`~pcapkit.corekit.fields.strings.PaddingField`,
            computed from the chunk's own ``length``; one with a nested
            parameter or error cause list folds its padding into that list, see
            :func:`~pcapkit.protocols.transport.sctp.schema.nested_length`.

        .. versionchanged:: 1.13.0

           Refuses ``chunks`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        self._check_collection(chunks, name='chunks')
        chunks_list = []  # type: list[Schema_Chunk | bytes]

        if isinstance(chunks, list):
            for schema in chunks:
                if isinstance(schema, bytes):
                    chunks_list.append(schema)
                elif isinstance(schema, Schema):
                    chunks_list.append(schema)
                else:
                    kind, args = cast('tuple[Enum_Chunk | int, dict[str, Any]]', schema)
                    code = self._make_index(kind, Enum_Chunk, bits=8, name='chunk type')
                    chunks_list.append(self._make_sctp_chunk(code, None, **args))
            return _last_item_only(chunks_list)

        # NOTE: One whose Length disagreed with its fields is the octets that Length declared (#3258),
        # which a construction reads again (#3519).
        for key, chunk in chunks.items(multi=True):
            code = self._make_index(key, Enum_Chunk, bits=8, name='chunk type')
            declared = check_declared(chunk, f'{self.alias}: [Chunk {code}]', self._reread_chunk,
                                      lambda read, code=code: self._make_sctp_chunk(code, read).pack())
            chunks_list.append(declared or self._make_sctp_chunk(code, chunk))
        return _last_item_only(chunks_list)

    def _decode_next_layer(self, dict_: 'Data_SCTP', proto: 'Optional[int]' = None,  # type: ignore[override]
                           length: 'Optional[int]' = None, *,
                           packet: 'Optional[dict[str, Any]]' = None) -> 'Data_SCTP':
        r"""Decode next layer protocol.

        Arguments:
            dict\_: info buffer
            proto: payload protocol identifier of the DATA or I-DATA chunk
                carrying the payload, if any
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Current protocol with next layer extracted.

        Important:
            This deliberately bypasses :meth:`Transport._decode_next_layer
            <pcapkit.protocols.transport.transport.Transport._decode_next_layer>`,
            which keys the lookup on port numbers, since SCTP keys it on the
            DATA or I-DATA chunk's payload protocol identifier instead.

            The PPID is passed through **unchanged**, registered or not, so that
            an unregistered payload is still labelled with the identifier it
            arrived with, as :meth:`Internet._import_next_layer
            <pcapkit.protocols.internet.internet.Internet._import_next_layer>`
            does for an unregistered transport type. Resolving it to
            :class:`~pcapkit.protocols.misc.raw.protocol.Raw` is
            :meth:`Protocol._import_next_layer
            <pcapkit.protocols.protocol.Protocol._import_next_layer>`'s job,
            through :meth:`Protocol._lookup_next_layer
            <pcapkit.protocols.protocol.Protocol._lookup_next_layer>`, which
            leaves :attr:`self.__proto__ <SCTP.__proto__>` untouched.

        """
        return ProtocolBase._decode_next_layer(  # pylint: disable=protected-access
            self, dict_, proto, length, packet=packet)  # type: ignore[arg-type]

    def _read_chunk_donone(self, schema: 'Schema_UnknownChunk', *, chunks: 'Chunks') -> 'Data_UnknownChunk':  # pylint: disable=unused-argument
        """Read SCTP chunk of an unsupported type.

        This is the fall-through for every chunk type :mod:`pcapkit` does not
        implement -- unassigned, reserved, or defined by an SCTP extension --
        as well as for the SCTP-defined but reserved ECNE and CWR chunks. The
        chunk's raw flags and value are recorded verbatim rather than raising,
        so that a bundle containing an unknown chunk still parses.

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        """
        return Data_UnknownChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            value=schema.value,
        )

    def _read_chunk_data(self, schema: 'Schema_DATAChunk', *, chunks: 'Chunks') -> 'Data_DATAChunk':  # pylint: disable=unused-argument
        """Read SCTP DATA chunk.

        Structure of SCTP DATA chunk [:rfc:`9260#section-3.3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 0    |  Res  |I|U|B|E|            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                              TSN                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Stream Identifier S      |   Stream Sequence Number n     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                  Payload Protocol Identifier                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /                 User Data (seq n of Stream S)                 /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data. A chunk with no user data, its ``length`` ``16``,
            keeps ``data`` empty: :rfc:`9260#section-3.3.1` forbids sending one,
            but :rfc:`9260#section-6.2` has the receiver answer it with an ABORT
            chunk carrying a "No User Data" error cause
            (:rfc:`9260#section-3.3.10.9`).

        """
        return Data_DATAChunk(
            type=schema.type,
            length=schema.length,
            flags=Data_DATAChunkFlags(
                reserved=schema.flags['reserved'],
                I=bool(schema.flags['I']),
                U=bool(schema.flags['U']),
                B=bool(schema.flags['B']),
                E=bool(schema.flags['E']),
            ),
            tsn=schema.tsn,
            stream_id=schema.stream_id,
            stream_seq=schema.stream_seq,
            ppid=schema.ppid,
            data=schema.data,
        )

    def _read_chunk_init(self, schema: 'Schema_INITChunk', *, chunks: 'Chunks') -> 'Data_INITChunk':  # pylint: disable=unused-argument
        """Read SCTP INIT chunk.

        Structure of SCTP INIT chunk [:rfc:`9260#section-3.3.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 1    |  Chunk Flags  |      Chunk Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Initiate Tag                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Advertised Receiver Window Credit (a_rwnd)           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Number of Outbound Streams   |   Number of Inbound Streams   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Initial TSN                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /              Optional/Variable-Length Parameters              /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data, its parameters kept as the octets of the parameter
            area where one is malformed, see
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`.

        """
        return Data_INITChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            init_tag=schema.init_tag,
            a_rwnd=schema.a_rwnd,
            outbound_streams=schema.outbound_streams,
            inbound_streams=schema.inbound_streams,
            init_tsn=schema.init_tsn,
            parameters=_read_nested(schema, 'parameters', self._read_sctp_parameters),
        )

    def _read_chunk_init_ack(self, schema: 'Schema_INITACKChunk', *, chunks: 'Chunks') -> 'Data_INITACKChunk':  # pylint: disable=unused-argument
        """Read SCTP INIT ACK chunk.

        Structure of SCTP INIT ACK chunk [:rfc:`9260#section-3.3.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 2    |  Chunk Flags  |         Chunk Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Initiate Tag                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |               Advertised Receiver Window Credit               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Number of Outbound Streams   |   Number of Inbound Streams   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Initial TSN                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /              Optional/Variable-Length Parameters              /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data, its parameters kept as the octets of the parameter
            area where one is malformed, see
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`.

        """
        return Data_INITACKChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            init_tag=schema.init_tag,
            a_rwnd=schema.a_rwnd,
            outbound_streams=schema.outbound_streams,
            inbound_streams=schema.inbound_streams,
            init_tsn=schema.init_tsn,
            parameters=_read_nested(schema, 'parameters', self._read_sctp_parameters),
        )

    def _read_chunk_sack(self, schema: 'Schema_SACKChunk', *, chunks: 'Chunks') -> 'Data_SACKChunk':  # pylint: disable=unused-argument
        """Read SCTP SACK chunk.

        Structure of SCTP SACK chunk [:rfc:`9260#section-3.3.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 3    |  Chunk Flags  |         Chunk Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      Cumulative TSN Ack                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Advertised Receiver Window Credit (a_rwnd)           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Number of Gap Ack Blocks = N  |  Number of Duplicate TSNs = M |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Gap Ack Block #1 Start     |     Gap Ack Block #1 End      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                              ...                              /
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Duplicate TSN 1                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                              ...                              /
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        Raises:
            ProtocolError: If ``length`` holds the fixed fields but falls short
                of the declared number of gap ack blocks and duplicate TSNs; one
                past them, or short of the fixed fields, is the chunk list's to
                report (:issue:`3258`).

        """
        if 16 <= schema.length < 16 + schema.num_gap_blocks * 4 + schema.num_dup_tsn * 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_SACKChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            cum_tsn_ack=schema.cum_tsn_ack,
            a_rwnd=schema.a_rwnd,
            num_gap_blocks=schema.num_gap_blocks,
            num_dup_tsn=schema.num_dup_tsn,
            gap_blocks=tuple(
                Data_GapAckBlock(
                    start=block.start,
                    end=block.end,
                ) for block in schema.gap_blocks
            ),
            dup_tsn=tuple(schema.dup_tsn),
        )

    def _read_chunk_heartbeat(self, schema: 'Schema_HeartbeatChunk', *, chunks: 'Chunks') -> 'Data_HeartbeatChunk':  # pylint: disable=unused-argument
        """Read SCTP HEARTBEAT chunk.

        Structure of SCTP HEARTBEAT chunk [:rfc:`9260#section-3.3.5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 4    |  Chunk Flags  |       Heartbeat Length        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /          Heartbeat Information TLV (Variable-Length)          /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data, its parameters kept as the octets of the parameter
            area where one is malformed, see
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        Note:
            :rfc:`9260#section-3.3.5` mandates exactly one Heartbeat Info
            parameter, but the parameters are modelled as a list so that a
            sender emitting more (or none) still parses.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_HeartbeatChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            parameters=_read_nested(schema, 'parameters', self._read_sctp_parameters),
        )

    def _read_chunk_heartbeat_ack(self, schema: 'Schema_HeartbeatACKChunk', *, chunks: 'Chunks') -> 'Data_HeartbeatACKChunk':  # pylint: disable=unused-argument
        """Read SCTP HEARTBEAT ACK chunk.

        Structure of SCTP HEARTBEAT ACK chunk [:rfc:`9260#section-3.3.6`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 5    |  Chunk Flags  |     Heartbeat Ack Length      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /          Heartbeat Information TLV (Variable-Length)          /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data, its parameters kept as the octets of the parameter
            area where one is malformed, see
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_HeartbeatACKChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            parameters=_read_nested(schema, 'parameters', self._read_sctp_parameters),
        )

    def _read_chunk_abort(self, schema: 'Schema_AbortChunk', *, chunks: 'Chunks') -> 'Data_AbortChunk':  # pylint: disable=unused-argument
        """Read SCTP ABORT chunk.

        Structure of SCTP ABORT chunk [:rfc:`9260#section-3.3.7`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 6    |  Reserved   |T|            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /                   zero or more Error Causes                   /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data, its causes kept as the octets of the cause
            area where one is malformed, see
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_AbortChunk(
            type=schema.type,
            length=schema.length,
            flags=Data_TBitFlags(
                reserved=schema.flags['reserved'],
                T=bool(schema.flags['T']),
            ),
            error=_read_nested(schema, 'error', self._read_sctp_causes),
        )

    def _read_chunk_shutdown(self, schema: 'Schema_ShutdownChunk', *, chunks: 'Chunks') -> 'Data_ShutdownChunk':  # pylint: disable=unused-argument
        """Read SCTP SHUTDOWN chunk.

        Structure of SCTP SHUTDOWN chunk [:rfc:`9260#section-3.3.8`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 7    |  Chunk Flags  |          Length = 8           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      Cumulative TSN Ack                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        """
        return Data_ShutdownChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            cum_tsn_ack=schema.cum_tsn_ack,
        )

    def _read_chunk_shutdown_ack(self, schema: 'Schema_ShutdownACKChunk', *, chunks: 'Chunks') -> 'Data_ShutdownACKChunk':  # pylint: disable=unused-argument
        """Read SCTP SHUTDOWN ACK chunk.

        Structure of SCTP SHUTDOWN ACK chunk [:rfc:`9260#section-3.3.9`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 8    |  Chunk Flags  |          Length = 4           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        """
        return Data_ShutdownACKChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
        )

    def _read_chunk_error(self, schema: 'Schema_ErrorChunk', *, chunks: 'Chunks') -> 'Data_ErrorChunk':  # pylint: disable=unused-argument
        """Read SCTP ERROR chunk.

        Structure of SCTP ERROR chunk [:rfc:`9260#section-3.3.10`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 9    |  Chunk Flags  |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /                   one or more Error Causes                    /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data, its causes kept as the octets of the cause
            area where one is malformed, see
            :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_ErrorChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            error=_read_nested(schema, 'error', self._read_sctp_causes),
        )

    def _read_chunk_cookie_echo(self, schema: 'Schema_CookieEchoChunk', *, chunks: 'Chunks') -> 'Data_CookieEchoChunk':  # pylint: disable=unused-argument
        """Read SCTP COOKIE ECHO chunk.

        Structure of SCTP COOKIE ECHO chunk [:rfc:`9260#section-3.3.11`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 10   |  Chunk Flags  |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                            Cookie                             /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        Note:
            A COOKIE ECHO chunk carries the *contents* of the state cookie
            parameter rather than the parameter itself, so the cookie is a plain
            :obj:`bytes` here rather than a
            :class:`~pcapkit.protocols.transport.sctp.data.StateCookieParameter`.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_CookieEchoChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            cookie=schema.cookie,
        )

    def _read_chunk_cookie_ack(self, schema: 'Schema_CookieACKChunk', *, chunks: 'Chunks') -> 'Data_CookieACKChunk':  # pylint: disable=unused-argument
        """Read SCTP COOKIE ACK chunk.

        Structure of SCTP COOKIE ACK chunk [:rfc:`9260#section-3.3.12`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 11   |  Chunk Flags  |          Length = 4           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        """
        return Data_CookieACKChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
        )

    def _read_chunk_shutdown_complete(self, schema: 'Schema_ShutdownCompleteChunk', *, chunks: 'Chunks') -> 'Data_ShutdownCompleteChunk':  # pylint: disable=unused-argument
        """Read SCTP SHUTDOWN COMPLETE chunk.

        Structure of SCTP SHUTDOWN COMPLETE chunk [:rfc:`9260#section-3.3.13`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 14   |  Reserved   |T|          Length = 4           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        """
        return Data_ShutdownCompleteChunk(
            type=schema.type,
            length=schema.length,
            flags=Data_TBitFlags(
                reserved=schema.flags['reserved'],
                T=bool(schema.flags['T']),
            ),
        )

    def _read_chunk_i_data(self, schema: 'Schema_IDATAChunk', *, chunks: 'Chunks') -> 'Data_IDATAChunk':  # pylint: disable=unused-argument
        """Read SCTP I-DATA chunk.

        Structure of SCTP I-DATA chunk [:rfc:`8260#section-2.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 64   |  Res  |I|U|B|E|       Length = Variable       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                              TSN                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Stream Identifier      |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      Message Identifier                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Payload Protocol Identifier / Fragment Sequence Number     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /                           User Data                           /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data. The field after the message identifier is the
            payload protocol identifier on the first fragment of a user
            message, with the ``B`` bit set, whose fragment sequence number is
            then ``0``, and the fragment sequence number on any later one. A
            chunk with no user data, its ``length`` ``20``, keeps ``data`` empty,
            as a DATA chunk does (:meth:`_read_chunk_data`), since
            :rfc:`8260#section-2.1` defines its Length as DATA's.

        """
        first = bool(schema.flags['B'])
        return Data_IDATAChunk(
            type=schema.type,
            length=schema.length,
            flags=Data_DATAChunkFlags(
                reserved=schema.flags['reserved'],
                I=bool(schema.flags['I']),
                U=bool(schema.flags['U']),
                B=first,
                E=bool(schema.flags['E']),
            ),
            tsn=schema.tsn,
            stream_id=schema.stream_id,
            reserved=schema.reserved,
            mid=schema.mid,
            ppid=schema.ppid if first else None,
            fsn=0 if first else cast('int', schema.fsn),
            data=schema.data,
        )

    def _read_chunk_pad(self, schema: 'Schema_PaddingChunk', *, chunks: 'Chunks') -> 'Data_PaddingChunk':  # pylint: disable=unused-argument
        """Read SCTP PAD chunk.

        Structure of SCTP PAD chunk [:rfc:`4820#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Type = 0x84   |   Flags=0     |             Length            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           \\                         Padding Data                          /
           /                                                               \\
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        Note:
            The receiver ignores the padding data (:rfc:`4820#section-3`), so
            it is kept as captured rather than checked.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Chunk {schema.type}] invalid format')

        return Data_PaddingChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            data=schema.data,
        )

    def _read_chunk_forward_tsn(self, schema: 'Schema_ForwardTSNChunk', *, chunks: 'Chunks') -> 'Data_ForwardTSNChunk':  # pylint: disable=unused-argument
        """Read SCTP FORWARD TSN chunk.

        Structure of SCTP FORWARD TSN chunk [:rfc:`3758#section-3.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 192  |  Flags = 0x00 |        Length = Variable      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      New Cumulative TSN                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |         Stream-1              |       Stream Sequence-1       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               /
           /                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |         Stream-N              |       Stream Sequence-N       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        """
        return Data_ForwardTSNChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            new_cum_tsn=schema.new_cum_tsn,
            streams=tuple(
                Data_ForwardTSNStream(
                    stream_id=entry.stream_id,
                    stream_seq=entry.stream_seq,
                ) for entry in schema.streams
            ),
        )

    def _read_chunk_i_forward_tsn(self, schema: 'Schema_IForwardTSNChunk', *, chunks: 'Chunks') -> 'Data_IForwardTSNChunk':  # pylint: disable=unused-argument
        """Read SCTP I-FORWARD-TSN chunk.

        Structure of SCTP I-FORWARD-TSN chunk [:rfc:`8260#section-2.3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Type = 194  | Flags = 0x00  |      Length = Variable        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       New Cumulative TSN                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |       Stream Identifier       |          Reserved           |U|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Message Identifier                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           \\                                                               \\
           /                                                               /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |       Stream Identifier       |          Reserved           |U|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Message Identifier                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed chunk schema
            chunks: extracted SCTP chunks

        Returns:
            Parsed chunk data.

        Raises:
            ProtocolError: On a construction, if an entry's Reserved bit is set,
                unless the engine :data:`~pcapkit.utilities.config.MIMIC` names
                accepts it (:ref:`mimic-mode-sctp`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, an entry's Reserved bit
                is set, unless that engine accepts it.

        .. versionchanged:: 1.13.0

           An entry's Reserved set (:rfc:`8260#section-2.3.1`) is warned of, and
           refused on a construction (:issue:`4323`).

        """
        # NOTE: An entry is a schema nested in its chunk, so its reserved bits are checked here (#4323).
        for entry in schema.streams:
            check_rules(entry, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved),
                        tag=f'[Chunk {schema.type}] ')
        return Data_IForwardTSNChunk(
            type=schema.type,
            length=schema.length,
            flags=schema.flags,
            new_cum_tsn=schema.new_cum_tsn,
            streams=tuple(
                Data_IForwardTSNStream(
                    stream_id=entry.stream_id,
                    reserved=entry.flags['reserved'],
                    U=bool(entry.flags['U']),
                    mid=entry.mid,
                ) for entry in schema.streams
            ),
        )

    def _read_param_donone(self, schema: 'Schema_UnknownParameter', *, parameters: 'Parameters') -> 'Data_UnknownParameter':  # pylint: disable=unused-argument
        """Read SCTP chunk parameter of an unsupported type.

        This is the fall-through for every chunk parameter type :mod:`pcapkit`
        does not implement. The parameter's value is recorded verbatim rather
        than raising, so a chunk carrying an unknown parameter still parses.

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        """
        return Data_UnknownParameter(
            type=schema.type,
            length=schema.length,
            value=schema.value,
        )

    def _read_param_hbinfo(self, schema: 'Schema_HeartbeatInfoParameter', *, parameters: 'Parameters') -> 'Data_HeartbeatInfoParameter':  # pylint: disable=unused-argument
        """Read SCTP heartbeat info parameter.

        Structure of SCTP heartbeat info parameter [:rfc:`9260#section-3.3.5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Heartbeat Info Type = 1    |        HB Info Length         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                Sender-Specific Heartbeat Info                 /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_HeartbeatInfoParameter(
            type=schema.type,
            length=schema.length,
            info=schema.info,
        )

    def _read_param_ipv4(self, schema: 'Schema_IPv4AddressParameter', *, parameters: 'Parameters') -> 'Data_IPv4AddressParameter':  # pylint: disable=unused-argument
        """Read SCTP IPv4 address parameter.

        Structure of SCTP IPv4 address parameter [:rfc:`9260#section-3.3.2.1.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 5            |          Length = 8           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         IPv4 Address                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.
        """
        return Data_IPv4AddressParameter(
            type=schema.type,
            length=schema.length,
            address=schema.address,
        )

    def _read_param_ipv6(self, schema: 'Schema_IPv6AddressParameter', *, parameters: 'Parameters') -> 'Data_IPv6AddressParameter':  # pylint: disable=unused-argument
        """Read SCTP IPv6 address parameter.

        Structure of SCTP IPv6 address parameter [:rfc:`9260#section-3.3.2.1.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 6            |          Length = 20          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |                         IPv6 Address                          |
           |                                                               |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.
        """
        return Data_IPv6AddressParameter(
            type=schema.type,
            length=schema.length,
            address=schema.address,
        )

    def _read_param_cookie(self, schema: 'Schema_StateCookieParameter', *, parameters: 'Parameters') -> 'Data_StateCookieParameter':  # pylint: disable=unused-argument
        """Read SCTP state cookie parameter.

        Structure of SCTP state cookie parameter [:rfc:`9260#section-3.3.3.1.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 7            |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                            Cookie                             /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_StateCookieParameter(
            type=schema.type,
            length=schema.length,
            cookie=schema.cookie,
        )

    def _read_param_unrecognized(self, schema: 'Schema_UnrecognizedParameter', *, parameters: 'Parameters') -> 'Data_UnrecognizedParameter':  # pylint: disable=unused-argument
        """Read SCTP unrecognized parameter parameter.

        Structure of SCTP unrecognized parameter [:rfc:`9260#section-3.3.3.1.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 8            |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                  Unrecognized Parameter                       /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        Note:
            The offending parameter is recorded as raw :obj:`bytes`, complete
            with its own type and length, rather than being parsed recursively:
            by definition the sender did not recognise it, so neither
            interpretation nor validation of its contents would be meaningful.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_UnrecognizedParameter(
            type=schema.type,
            length=schema.length,
            value=schema.value,
        )

    def _read_param_preservative(self, schema: 'Schema_CookiePreservativeParameter', *, parameters: 'Parameters') -> 'Data_CookiePreservativeParameter':  # pylint: disable=unused-argument
        """Read SCTP cookie preservative parameter.

        Structure of SCTP cookie preservative parameter [:rfc:`9260#section-3.3.2.1.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 9            |          Length = 8           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |         Suggested Cookie Life-Span Increment (msec.)          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.
        """
        return Data_CookiePreservativeParameter(
            type=schema.type,
            length=schema.length,
            increment=schema.increment,
        )

    def _read_param_hostname(self, schema: 'Schema_HostNameAddressParameter', *, parameters: 'Parameters') -> 'Data_HostNameAddressParameter':  # pylint: disable=unused-argument
        """Read SCTP host name address parameter.

        Structure of SCTP host name address parameter [:rfc:`9260#section-3.3.2.1.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 11           |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                           Host Name                           /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        Note:
            The usage of this parameter is deprecated by
            :rfc:`9260#section-3.3.2.1.4`; it is parsed so that a packet
            carrying one can still be inspected. The host name is kept as raw
            :obj:`bytes`, including any null terminator, since the encoding is
            not specified on the wire. A name captured without a terminator is
            kept as read and rebuilds as read (:issue:`1482`).

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_HostNameAddressParameter(
            type=schema.type,
            length=schema.length,
            name=schema.name,
        )

    def _read_param_addrtypes(self, schema: 'Schema_SupportedAddressTypesParameter', *, parameters: 'Parameters') -> 'Data_SupportedAddressTypesParameter':  # pylint: disable=unused-argument
        """Read SCTP supported address types parameter.

        Structure of SCTP supported address types parameter [:rfc:`9260#section-3.3.2.1.5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Type = 12           |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Address Type #1        |        Address Type #2        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            ......                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** ``4`` plus a multiple of
                ``2``.

        """
        if schema.length < 4 or (schema.length - 4) % 2:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_SupportedAddressTypesParameter(
            type=schema.type,
            length=schema.length,
            types=tuple(schema.types),
        )

    def _read_param_pad(self, schema: 'Schema_PaddingParameter', *, parameters: 'Parameters') -> 'Data_PaddingParameter':  # pylint: disable=unused-argument
        """Read SCTP padding parameter.

        Structure of SCTP padding parameter [:rfc:`4820#section-4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Parameter Type = 0x8005   |       Parameter Length        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                                                               /
           \\                          Padding Data                         \\
           /                                                               /
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        Note:
            :rfc:`4820#section-4` allows the parameter in an INIT chunk alone,
            but it is parsed wherever it is found, as the receiver discards it.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_PaddingParameter(
            type=schema.type,
            length=schema.length,
            data=schema.data,
        )

    def _read_param_extensions(self, schema: 'Schema_SupportedExtensionsParameter', *, parameters: 'Parameters') -> 'Data_SupportedExtensionsParameter':  # pylint: disable=unused-argument
        """Read SCTP supported extensions parameter.

        Structure of SCTP supported extensions parameter [:rfc:`5061#section-4.2.7`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Parameter Type = 0x8008   |      Parameter Length         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | CHUNK TYPE 1  |  CHUNK TYPE 2 |  CHUNK TYPE 3 |  CHUNK TYPE 4 |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                             ....                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | CHUNK TYPE N  |      PAD      |      PAD      |      PAD      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Param {schema.type}] invalid format')

        return Data_SupportedExtensionsParameter(
            type=schema.type,
            length=schema.length,
            types=tuple(schema.types),
        )

    def _read_param_forward_tsn_supported(self, schema: 'Schema_ForwardTSNSupportedParameter', *, parameters: 'Parameters') -> 'Data_ForwardTSNSupportedParameter':  # pylint: disable=unused-argument
        """Read SCTP Forward-TSN-Supported parameter.

        Structure of SCTP Forward-TSN-Supported parameter [:rfc:`3758#section-3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Parameter Type = 49152     |  Parameter Length = 4         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed parameter schema
            parameters: extracted SCTP chunk parameters

        Returns:
            Parsed parameter data.
        """
        return Data_ForwardTSNSupportedParameter(
            type=schema.type,
            length=schema.length,
        )

    def _read_cause_donone(self, schema: 'Schema_UnknownCause', *, causes: 'Causes') -> 'Data_UnknownCause':  # pylint: disable=unused-argument
        """Read SCTP error cause of an unsupported cause code.

        This is the fall-through for every error cause code :mod:`pcapkit` does
        not implement, e.g. those registered by SCTP extensions. The
        cause-specific information is recorded verbatim rather than raising.

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        """
        return Data_UnknownCause(
            code=schema.code,
            length=schema.length,
            value=schema.value,
        )

    def _read_cause_invalid_stream(self, schema: 'Schema_InvalidStreamIdentifierCause', *, causes: 'Causes') -> 'Data_InvalidStreamIdentifierCause':  # pylint: disable=unused-argument
        """Read SCTP invalid stream identifier error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 1         |       Cause Length = 8        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |       Stream Identifier       |          (Reserved)           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.
        """
        return Data_InvalidStreamIdentifierCause(
            code=schema.code,
            length=schema.length,
            stream_id=schema.stream_id,
            reserved=schema.reserved,
        )

    def _read_cause_missing_param(self, schema: 'Schema_MissingMandatoryParameterCause', *, causes: 'Causes') -> 'Data_MissingMandatoryParameterCause':  # pylint: disable=unused-argument
        """Read SCTP missing mandatory parameter error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 2         |   Cause Length = 8 + N * 2    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                 Number of missing params = N                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Missing Param Type #1     |     Missing Param Type #2     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` does **NOT** match the declared number
                of missing parameters.

        """
        if schema.length != 8 + schema.num * 2:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_MissingMandatoryParameterCause(
            code=schema.code,
            length=schema.length,
            num=schema.num,
            types=tuple(schema.types),
        )

    def _read_cause_stale_cookie(self, schema: 'Schema_StaleCookieCause', *, causes: 'Causes') -> 'Data_StaleCookieCause':  # pylint: disable=unused-argument
        """Read SCTP stale cookie error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 3         |       Cause Length = 8        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                 Measure of Staleness (usec.)                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.
        """
        return Data_StaleCookieCause(
            code=schema.code,
            length=schema.length,
            staleness=schema.staleness,
        )

    def _read_cause_out_of_resource(self, schema: 'Schema_OutOfResourceCause', *, causes: 'Causes') -> 'Data_OutOfResourceCause':  # pylint: disable=unused-argument
        """Read SCTP out of resource error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 4         |       Cause Length = 4        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.
        """
        return Data_OutOfResourceCause(
            code=schema.code,
            length=schema.length,
        )

    def _read_cause_unresolvable_addr(self, schema: 'Schema_UnresolvableAddressCause', *, causes: 'Causes') -> 'Data_UnresolvableAddressCause':  # pylint: disable=unused-argument
        """Read SCTP unresolvable address error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 5         |         Cause Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                     Unresolvable Address                      /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_UnresolvableAddressCause(
            code=schema.code,
            length=schema.length,
            value=schema.value,
        )

    def _read_cause_unrecognized_chunk(self, schema: 'Schema_UnrecognizedChunkTypeCause', *, causes: 'Causes') -> 'Data_UnrecognizedChunkTypeCause':  # pylint: disable=unused-argument
        """Read SCTP unrecognized chunk type error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.6`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 6         |         Cause Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                      Unrecognized Chunk                       /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_UnrecognizedChunkTypeCause(
            code=schema.code,
            length=schema.length,
            value=schema.value,
        )

    def _read_cause_invalid_param(self, schema: 'Schema_InvalidMandatoryParameterCause', *, causes: 'Causes') -> 'Data_InvalidMandatoryParameterCause':  # pylint: disable=unused-argument
        """Read SCTP invalid mandatory parameter error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.7`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 7         |       Cause Length = 4        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.
        """
        return Data_InvalidMandatoryParameterCause(
            code=schema.code,
            length=schema.length,
        )

    def _read_cause_unrecognized_params(self, schema: 'Schema_UnrecognizedParametersCause', *, causes: 'Causes') -> 'Data_UnrecognizedParametersCause':  # pylint: disable=unused-argument
        """Read SCTP unrecognized parameters error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.8`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 8         |         Cause Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                    Unrecognized Parameters                    /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_UnrecognizedParametersCause(
            code=schema.code,
            length=schema.length,
            value=schema.value,
        )

    def _read_cause_no_user_data(self, schema: 'Schema_NoUserDataCause', *, causes: 'Causes') -> 'Data_NoUserDataCause':  # pylint: disable=unused-argument
        """Read SCTP no user data error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.9`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 9         |       Cause Length = 8        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                              TSN                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.
        """
        return Data_NoUserDataCause(
            code=schema.code,
            length=schema.length,
            tsn=schema.tsn,
        )

    def _read_cause_cookie_shutdown(self, schema: 'Schema_CookieReceivedWhileShuttingDownCause', *, causes: 'Causes') -> 'Data_CookieReceivedWhileShuttingDownCause':  # pylint: disable=unused-argument
        """Read SCTP cookie received while shutting down error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.10`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 10        |       Cause Length = 4        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.
        """
        return Data_CookieReceivedWhileShuttingDownCause(
            code=schema.code,
            length=schema.length,
        )

    def _read_cause_restart_addr(self, schema: 'Schema_RestartOfAnAssociationWithNewAddressesCause', *, causes: 'Causes') -> 'Data_RestartOfAnAssociationWithNewAddressesCause':  # pylint: disable=unused-argument
        """Read SCTP restart of an association with new addresses error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.11`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 11        |         Cause Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                       New Address TLVs                        /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_RestartOfAnAssociationWithNewAddressesCause(
            code=schema.code,
            length=schema.length,
            value=schema.value,
        )

    def _read_cause_user_abort(self, schema: 'Schema_UserInitiatedAbortCause', *, causes: 'Causes') -> 'Data_UserInitiatedAbortCause':  # pylint: disable=unused-argument
        """Read SCTP user-initiated abort error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.12`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 12        |         Cause Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                   Upper Layer Abort Reason                    /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_UserInitiatedAbortCause(
            code=schema.code,
            length=schema.length,
            info=schema.info,
        )

    def _read_cause_protocol_violation(self, schema: 'Schema_ProtocolViolationCause', *, causes: 'Causes') -> 'Data_ProtocolViolationCause':  # pylint: disable=unused-argument
        """Read SCTP protocol violation error cause.

        Structure of the cause [:rfc:`9260#section-3.3.10.13`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Cause Code = 13        |         Cause Length          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                    Additional Information                     /
           \\                                                               \\
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed error cause schema
            causes: extracted SCTP error causes

        Returns:
            Parsed error cause data.

        Raises:
            ProtocolError: If ``length`` is **NOT** at least ``4``.

        """
        if schema.length < 4:
            raise ProtocolError(f'{self.alias}: [Cause {schema.code}] invalid format')

        return Data_ProtocolViolationCause(
            code=schema.code,
            length=schema.length,
            info=schema.info,
        )

    def _make_chunk_donone(self, code: 'Enum_Chunk', chunk: 'Optional[Data_UnknownChunk]' = None, *,
                           flags: 'bytes' = b'\x00',
                           value: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_UnknownChunk':
        """Make SCTP chunk of an unsupported type.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            value: chunk value in :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        """
        if chunk is not None:
            flags = chunk.flags
            value = chunk.value

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        return Schema_UnknownChunk(
            type=code,
            flags=flags,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Chunk {code}] length'),
            value=value,
        )

    @keyword_aliases({'flags': {'reserved': 'flags_reserved', 'I': 'I', 'U': 'U', 'B': 'B', 'E': 'E'}})
    def _make_chunk_data(self, code: 'Enum_Chunk', chunk: 'Optional[Data_DATAChunk]' = None, *,
                         flags_reserved: 'int' = 0,
                         I: 'bool' = False,  # noqa: E741
                         U: 'bool' = False,
                         B: 'bool' = True,
                         E: 'bool' = True,
                         tsn: 'int' = 0,
                         stream_id: 'int' = 0,
                         stream_seq: 'int' = 0,
                         ppid: 'Enum_PayloadProtocolIdentifier | int' = 0,
                         data: 'bytes' = b'',
                         **kwargs: 'Any') -> 'Schema_DATAChunk':
        """Make SCTP DATA chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags_reserved: reserved bits of the chunk flags
            I: immediate bit
            U: unordered bit
            B: beginning fragment bit
            E: ending fragment bit
            tsn: transmission sequence number
            stream_id: stream identifier
            stream_seq: stream sequence number
            ppid: payload protocol identifier, as a member or an :obj:`int`
                code
            data: user data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``data`` is empty with no ``chunk`` given, since
                :rfc:`9260#section-3.3.1` has a sender carry at least one byte
                of user data, a field does not fit its width, or ``ppid`` is a
                name, a :obj:`bool` or a code the field cannot carry.

        Note:
            ``flags_reserved`` defaults to zero, the value :rfc:`9260#section-3.3.1`
            has a sender write in the chunk flags' reserved bits; a parsed chunk's
            are kept as received, and so is a parsed chunk with no user data
            (:meth:`_read_chunk_data`).

        .. versionchanged:: 1.10.1

           ``reserved``, ``I``, ``U``, ``B`` and ``E`` are taken from a ``flags``
           mapping as well, as the data model nests them, so a rebuild from its fields
           keeps them; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.11.0

           The flags' reserved bits are ``flags_reserved``, taken from a ``flags``
           mapping's ``reserved`` as well, as the I-DATA chunk's are
           (:issue:`3609`). ``reserved``, which names no field of the chunk, is
           refused as any other unknown keyword of a chunk is.

        """
        if chunk is not None:
            flags_reserved = chunk.flags.reserved
            I = chunk.flags.I  # noqa: E741
            U = chunk.flags.U
            B = chunk.flags.B
            E = chunk.flags.E
            tsn = chunk.tsn
            stream_id = chunk.stream_id
            stream_seq = chunk.stream_seq
            ppid = chunk.ppid
            data = chunk.data

        # NOTE: a parsed chunk keeps the empty user data it arrived with (RFC 9260 6.2, #3215).
        if not data and chunk is None:
            raise ProtocolError(f'{self.alias}: [Chunk {code}] invalid data: '
                                f'must be at least one octet, not {data!r}')

        return Schema_DATAChunk(
            type=code,
            flags={
                'reserved': self._make_uint(flags_reserved, bits=4, name=f'[Chunk {code}] flags_reserved'),
                'I': int(I),
                'U': int(U),
                'B': int(B),
                'E': int(E),
            },
            length=self._make_uint(len(data) + 16, bits=16, name=f'[Chunk {code}] length'),
            tsn=self._make_uint(tsn, bits=32, name=f'[Chunk {code}] tsn'),
            stream_id=self._make_uint(stream_id, bits=16, name=f'[Chunk {code}] stream_id'),
            stream_seq=self._make_uint(stream_seq, bits=16, name=f'[Chunk {code}] stream_seq'),
            ppid=self._make_index(ppid, Enum_PayloadProtocolIdentifier, bits=32,
                                  name=f'[Chunk {code}] ppid'),
            data=data,
        )

    def _make_chunk_init(self, code: 'Enum_Chunk', chunk: 'Optional[Data_INITChunk]' = None, *,
                         flags: 'bytes' = b'\x00',
                         init_tag: 'int' = 0,
                         a_rwnd: 'int' = 1500,  # minimum permitted by [RFC 9260]
                         outbound_streams: 'int' = 1,
                         inbound_streams: 'int' = 1,
                         init_tsn: 'int' = 0,
                         parameters: 'Optional[list[Schema_Parameter | tuple[Enum_Parameter | int, dict[str, Any]] | bytes] | Parameters | bytes]' = None,  # pylint: disable=line-too-long
                         **kwargs: 'Any') -> 'Schema_INITChunk':
        """Make SCTP INIT chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            init_tag: initiate tag
            a_rwnd: advertised receiver window credit
            outbound_streams: number of outbound streams
            inbound_streams: number of inbound streams
            init_tsn: initial transmission sequence number
            parameters: optional and variable-length parameters, or the
                octets of a parameter area kept raw
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or a field
                does not fit its width.

        Note:
            The chunk flags are reserved by :rfc:`9260#section-3.3.2`, so they
            default to zero; a parsed chunk's flags are kept as received.

        .. versionchanged:: 1.13.0

           A ``chunk`` without ``length`` is given the length a fresh chunk
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if chunk is not None:
            flags = chunk.flags
            init_tag = chunk.init_tag
            a_rwnd = chunk.a_rwnd
            outbound_streams = chunk.outbound_streams
            inbound_streams = chunk.inbound_streams
            init_tsn = chunk.init_tsn
            parameters = chunk.parameters

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        if parameters is not None:
            parameters_value = self._make_sctp_parameters(parameters)
        else:
            parameters_value = []
        length = self._make_nested_length(20, parameters_value,
                                          None if chunk is None else chunk.get('length'))

        return Schema_INITChunk(
            type=code,
            flags=flags,
            length=self._make_uint(length, bits=16, name=f'[Chunk {code}] length'),
            init_tag=self._make_uint(init_tag, bits=32, name=f'[Chunk {code}] init_tag'),
            a_rwnd=self._make_uint(a_rwnd, bits=32, name=f'[Chunk {code}] a_rwnd'),
            outbound_streams=self._make_uint(outbound_streams, bits=16, name=f'[Chunk {code}] outbound_streams'),
            inbound_streams=self._make_uint(inbound_streams, bits=16, name=f'[Chunk {code}] inbound_streams'),
            init_tsn=self._make_uint(init_tsn, bits=32, name=f'[Chunk {code}] init_tsn'),
            parameters=parameters_value,
        )

    def _make_chunk_init_ack(self, code: 'Enum_Chunk', chunk: 'Optional[Data_INITACKChunk]' = None, *,
                             flags: 'bytes' = b'\x00',
                             init_tag: 'int' = 0,
                             a_rwnd: 'int' = 1500,  # minimum permitted by [RFC 9260]
                             outbound_streams: 'int' = 1,
                             inbound_streams: 'int' = 1,
                             init_tsn: 'int' = 0,
                             parameters: 'Optional[list[Schema_Parameter | tuple[Enum_Parameter | int, dict[str, Any]] | bytes] | Parameters | bytes]' = None,  # pylint: disable=line-too-long
                             **kwargs: 'Any') -> 'Schema_INITACKChunk':
        """Make SCTP INIT ACK chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            init_tag: initiate tag
            a_rwnd: advertised receiver window credit
            outbound_streams: number of outbound streams
            inbound_streams: number of inbound streams
            init_tsn: initial transmission sequence number
            parameters: optional and variable-length parameters, or the
                octets of a parameter area kept raw
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or a field
                does not fit its width.

        .. versionchanged:: 1.13.0

           A ``chunk`` without ``length`` is given the length a fresh chunk
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if chunk is not None:
            flags = chunk.flags
            init_tag = chunk.init_tag
            a_rwnd = chunk.a_rwnd
            outbound_streams = chunk.outbound_streams
            inbound_streams = chunk.inbound_streams
            init_tsn = chunk.init_tsn
            parameters = chunk.parameters

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        if parameters is not None:
            parameters_value = self._make_sctp_parameters(parameters)
        else:
            parameters_value = []
        length = self._make_nested_length(20, parameters_value,
                                          None if chunk is None else chunk.get('length'))

        return Schema_INITACKChunk(
            type=code,
            flags=flags,
            length=self._make_uint(length, bits=16, name=f'[Chunk {code}] length'),
            init_tag=self._make_uint(init_tag, bits=32, name=f'[Chunk {code}] init_tag'),
            a_rwnd=self._make_uint(a_rwnd, bits=32, name=f'[Chunk {code}] a_rwnd'),
            outbound_streams=self._make_uint(outbound_streams, bits=16, name=f'[Chunk {code}] outbound_streams'),
            inbound_streams=self._make_uint(inbound_streams, bits=16, name=f'[Chunk {code}] inbound_streams'),
            init_tsn=self._make_uint(init_tsn, bits=32, name=f'[Chunk {code}] init_tsn'),
            parameters=parameters_value,
        )

    def _make_chunk_sack(self, code: 'Enum_Chunk', chunk: 'Optional[Data_SACKChunk]' = None, *,
                         flags: 'bytes' = b'\x00',
                         cum_tsn_ack: 'int' = 0,
                         a_rwnd: 'int' = 1500,  # the INIT minimum [RFC 9260]; a SACK may advertise less
                         gap_blocks: 'Optional[list[Schema_GapAckBlock | Data_GapAckBlock | tuple[int, int]]]' = None,  # pylint: disable=line-too-long
                         dup_tsn: 'Optional[list[int]]' = None,
                         **kwargs: 'Any') -> 'Schema_SACKChunk':
        """Make SCTP SACK chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            cum_tsn_ack: cumulative TSN ack
            a_rwnd: advertised receiver window credit
            gap_blocks: gap ack blocks, each as a schema, a data model or a
                ``(start, end)`` pair
            dup_tsn: duplicate TSNs
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or a
                field, a gap ack block's offset or a duplicate TSN does not
                fit its width.

        Note:
            The counts of gap ack blocks and duplicate TSNs are derived from the
            supplied lists rather than taken as arguments, so that they cannot
            disagree with the lists they count.

        """
        if chunk is not None:
            flags = chunk.flags
            cum_tsn_ack = chunk.cum_tsn_ack
            a_rwnd = chunk.a_rwnd
            gap_blocks = list(chunk.gap_blocks)
            dup_tsn = list(chunk.dup_tsn)

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        blocks = []  # type: list[Schema_GapAckBlock]
        for block in gap_blocks or []:
            if isinstance(block, Schema_GapAckBlock):
                blocks.append(block)
            else:
                start, end = ((block.start, block.end) if isinstance(block, Data_GapAckBlock)
                              else cast('tuple[int, int]', block))
                blocks.append(Schema_GapAckBlock(
                    start=self._make_uint(start, bits=16, name=f'[Chunk {code}] gap block start'),
                    end=self._make_uint(end, bits=16, name=f'[Chunk {code}] gap block end'),
                ))
        tsn_list = [self._make_uint(tsn, bits=32, name=f'[Chunk {code}] dup_tsn') for tsn in dup_tsn or []]

        return Schema_SACKChunk(
            type=code,
            flags=flags,
            length=self._make_uint(16 + len(blocks) * 4 + len(tsn_list) * 4, bits=16,
                                   name=f'[Chunk {code}] length'),
            cum_tsn_ack=self._make_uint(cum_tsn_ack, bits=32, name=f'[Chunk {code}] cum_tsn_ack'),
            a_rwnd=self._make_uint(a_rwnd, bits=32, name=f'[Chunk {code}] a_rwnd'),
            num_gap_blocks=len(blocks),
            num_dup_tsn=len(tsn_list),
            gap_blocks=blocks,
            dup_tsn=tsn_list,
        )

    def _make_chunk_heartbeat(self, code: 'Enum_Chunk', chunk: 'Optional[Data_HeartbeatChunk]' = None, *,
                              flags: 'bytes' = b'\x00',
                              parameters: 'Optional[list[Schema_Parameter | tuple[Enum_Parameter | int, dict[str, Any]] | bytes] | Parameters | bytes]' = None,  # pylint: disable=line-too-long
                              **kwargs: 'Any') -> 'Schema_HeartbeatChunk':
        """Make SCTP HEARTBEAT chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            parameters: heartbeat information parameters, or the octets
                of a parameter area kept raw
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        .. versionchanged:: 1.13.0

           A ``chunk`` without ``length`` is given the length a fresh chunk
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if chunk is not None:
            flags = chunk.flags
            parameters = chunk.parameters

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        if parameters is not None:
            parameters_value = self._make_sctp_parameters(parameters)
        else:
            parameters_value = []
        length = self._make_nested_length(4, parameters_value,
                                          None if chunk is None else chunk.get('length'))

        return Schema_HeartbeatChunk(
            type=code,
            flags=flags,
            length=self._make_uint(length, bits=16, name=f'[Chunk {code}] length'),
            parameters=parameters_value,
        )

    def _make_chunk_heartbeat_ack(self, code: 'Enum_Chunk', chunk: 'Optional[Data_HeartbeatACKChunk]' = None, *,
                                  flags: 'bytes' = b'\x00',
                                  parameters: 'Optional[list[Schema_Parameter | tuple[Enum_Parameter | int, dict[str, Any]] | bytes] | Parameters | bytes]' = None,  # pylint: disable=line-too-long
                                  **kwargs: 'Any') -> 'Schema_HeartbeatACKChunk':
        """Make SCTP HEARTBEAT ACK chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            parameters: heartbeat information parameters, or the octets
                of a parameter area kept raw
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        .. versionchanged:: 1.13.0

           A ``chunk`` without ``length`` is given the length a fresh chunk
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if chunk is not None:
            flags = chunk.flags
            parameters = chunk.parameters

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        if parameters is not None:
            parameters_value = self._make_sctp_parameters(parameters)
        else:
            parameters_value = []
        length = self._make_nested_length(4, parameters_value,
                                          None if chunk is None else chunk.get('length'))

        return Schema_HeartbeatACKChunk(
            type=code,
            flags=flags,
            length=self._make_uint(length, bits=16, name=f'[Chunk {code}] length'),
            parameters=parameters_value,
        )

    @keyword_aliases({'flags': {'reserved': 'flags_reserved', 'T': 'T'}})
    def _make_chunk_abort(self, code: 'Enum_Chunk', chunk: 'Optional[Data_AbortChunk]' = None, *,
                          flags_reserved: 'int' = 0,
                          T: 'bool' = False,
                          error: 'Optional[list[Schema_ErrorCause | tuple[Enum_CauseCode | int, dict[str, Any]] | bytes] | Causes | bytes]' = None,  # pylint: disable=line-too-long
                          **kwargs: 'Any') -> 'Schema_AbortChunk':
        """Make SCTP ABORT chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags_reserved: reserved bits of the chunk flags
            T: whether the verification tag has been reflected
            error: zero or more error causes, or the octets of a cause area
                kept raw
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags_reserved`` does not fit 7 bits.

        Note:
            ``flags_reserved`` defaults to zero, the value
            :rfc:`9260#section-3.3.7` has a sender write in the chunk flags'
            reserved bits; a parsed chunk's are kept as received.

        .. versionchanged:: 1.10.1

           ``reserved`` and ``T`` are taken from a ``flags`` mapping as well, as the
           data model nests them, so a rebuild from its fields keeps them; a value given
           under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.11.0

           The flags' reserved bits are ``flags_reserved``, taken from a ``flags``
           mapping's ``reserved`` as well, as the DATA and I-DATA chunks' are
           (:issue:`3609`). ``reserved``, which names no field of the chunk, is
           refused as any other unknown keyword of a chunk is.

        .. versionchanged:: 1.13.0

           A ``chunk`` without ``length`` is given the length a fresh chunk
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if chunk is not None:
            flags_reserved = chunk.flags.reserved
            T = chunk.flags.T
            error = chunk.error

        if error is not None:
            error_value = self._make_sctp_causes(error)
        else:
            error_value = []
        length = self._make_nested_length(4, error_value,
                                          None if chunk is None else chunk.get('length'))

        return Schema_AbortChunk(
            type=code,
            flags={
                'reserved': self._make_uint(flags_reserved, bits=7, name=f'[Chunk {code}] flags_reserved'),
                'T': int(T),
            },
            length=self._make_uint(length, bits=16, name=f'[Chunk {code}] length'),
            error=error_value,
        )

    def _make_chunk_shutdown(self, code: 'Enum_Chunk', chunk: 'Optional[Data_ShutdownChunk]' = None, *,
                             flags: 'bytes' = b'\x00',
                             cum_tsn_ack: 'int' = 0,
                             **kwargs: 'Any') -> 'Schema_ShutdownChunk':
        """Make SCTP SHUTDOWN chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            cum_tsn_ack: cumulative TSN ack
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or
                ``cum_tsn_ack`` does not fit 32 bits.

        """
        if chunk is not None:
            flags = chunk.flags
            cum_tsn_ack = chunk.cum_tsn_ack

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        return Schema_ShutdownChunk(
            type=code,
            flags=flags,
            length=8,
            cum_tsn_ack=self._make_uint(cum_tsn_ack, bits=32, name=f'[Chunk {code}] cum_tsn_ack'),
        )

    def _make_chunk_shutdown_ack(self, code: 'Enum_Chunk', chunk: 'Optional[Data_ShutdownACKChunk]' = None, *,
                                 flags: 'bytes' = b'\x00',
                                 **kwargs: 'Any') -> 'Schema_ShutdownACKChunk':
        """Make SCTP SHUTDOWN ACK chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        """
        if chunk is not None:
            flags = chunk.flags

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        return Schema_ShutdownACKChunk(
            type=code,
            flags=flags,
            length=4,
        )

    def _make_chunk_error(self, code: 'Enum_Chunk', chunk: 'Optional[Data_ErrorChunk]' = None, *,
                          flags: 'bytes' = b'\x00',
                          error: 'Optional[list[Schema_ErrorCause | tuple[Enum_CauseCode | int, dict[str, Any]] | bytes] | Causes | bytes]' = None,  # pylint: disable=line-too-long
                          **kwargs: 'Any') -> 'Schema_ErrorChunk':
        """Make SCTP ERROR chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            error: one or more error causes, or the octets of a cause area
                kept raw
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        .. versionchanged:: 1.13.0

           A ``chunk`` without ``length`` is given the length a fresh chunk
           gets, rather than raising :exc:`AttributeError` (:issue:`4082`).

        """
        if chunk is not None:
            flags = chunk.flags
            error = chunk.error

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        if error is not None:
            error_value = self._make_sctp_causes(error)
        else:
            error_value = []
        length = self._make_nested_length(4, error_value,
                                          None if chunk is None else chunk.get('length'))

        return Schema_ErrorChunk(
            type=code,
            flags=flags,
            length=self._make_uint(length, bits=16, name=f'[Chunk {code}] length'),
            error=error_value,
        )

    def _make_chunk_cookie_echo(self, code: 'Enum_Chunk', chunk: 'Optional[Data_CookieEchoChunk]' = None, *,
                                flags: 'bytes' = b'\x00',
                                cookie: 'bytes' = b'',
                                **kwargs: 'Any') -> 'Schema_CookieEchoChunk':
        """Make SCTP COOKIE ECHO chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            cookie: state cookie, as received in the INIT ACK chunk's state
                cookie parameter
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        """
        if chunk is not None:
            flags = chunk.flags
            cookie = chunk.cookie

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        return Schema_CookieEchoChunk(
            type=code,
            flags=flags,
            length=self._make_uint(len(cookie) + 4, bits=16, name=f'[Chunk {code}] length'),
            cookie=cookie,
        )

    def _make_chunk_cookie_ack(self, code: 'Enum_Chunk', chunk: 'Optional[Data_CookieACKChunk]' = None, *,
                               flags: 'bytes' = b'\x00',
                               **kwargs: 'Any') -> 'Schema_CookieACKChunk':
        """Make SCTP COOKIE ACK chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte.

        """
        if chunk is not None:
            flags = chunk.flags

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        return Schema_CookieACKChunk(
            type=code,
            flags=flags,
            length=4,
        )

    @keyword_aliases({'flags': {'reserved': 'flags_reserved', 'T': 'T'}})
    def _make_chunk_shutdown_complete(self, code: 'Enum_Chunk', chunk: 'Optional[Data_ShutdownCompleteChunk]' = None, *,
                                      flags_reserved: 'int' = 0,
                                      T: 'bool' = False,
                                      **kwargs: 'Any') -> 'Schema_ShutdownCompleteChunk':
        """Make SCTP SHUTDOWN COMPLETE chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags_reserved: reserved bits of the chunk flags
            T: whether the verification tag has been reflected
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags_reserved`` does not fit 7 bits.

        Note:
            ``flags_reserved`` defaults to zero, the value
            :rfc:`9260#section-3.3.13` has a sender write in the chunk flags'
            reserved bits; a parsed chunk's are kept as received.

        .. versionchanged:: 1.10.1

           ``reserved`` and ``T`` are taken from a ``flags`` mapping as well, as the
           data model nests them, so a rebuild from its fields keeps them; a value given
           under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.11.0

           The flags' reserved bits are ``flags_reserved``, taken from a ``flags``
           mapping's ``reserved`` as well, as the DATA and I-DATA chunks' are
           (:issue:`3609`). ``reserved``, which names no field of the chunk, is
           refused as any other unknown keyword of a chunk is.

        """
        if chunk is not None:
            flags_reserved = chunk.flags.reserved
            T = chunk.flags.T

        return Schema_ShutdownCompleteChunk(
            type=code,
            flags={
                'reserved': self._make_uint(flags_reserved, bits=7, name=f'[Chunk {code}] flags_reserved'),
                'T': int(T),
            },
            length=4,
        )

    @keyword_aliases({'flags': {'reserved': 'flags_reserved', 'I': 'I', 'U': 'U', 'B': 'B', 'E': 'E'}})
    def _make_chunk_i_data(self, code: 'Enum_Chunk', chunk: 'Optional[Data_IDATAChunk]' = None, *,
                           flags_reserved: 'int' = 0,
                           I: 'bool' = False,  # noqa: E741
                           U: 'bool' = False,
                           B: 'bool' = True,
                           E: 'bool' = True,
                           tsn: 'int' = 0,
                           stream_id: 'int' = 0,
                           reserved: 'int' = 0,
                           mid: 'int' = 0,
                           ppid: 'Optional[Enum_PayloadProtocolIdentifier | int]' = None,
                           fsn: 'int' = 0,
                           data: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_IDATAChunk':
        """Make SCTP I-DATA chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags_reserved: reserved bits of the chunk flags
            I: immediate bit
            U: unordered bit
            B: beginning fragment bit
            E: ending fragment bit
            tsn: transmission sequence number
            stream_id: stream identifier
            reserved: reserved field after the stream identifier
            mid: message identifier
            ppid: payload protocol identifier of a first fragment, as a member
                or an :obj:`int` code; :obj:`None` writes ``0`` there
            fsn: fragment sequence number of a later fragment
            data: user data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``data`` is empty with no ``chunk`` given, since
                :rfc:`8260#section-2.2.2` keeps the DATA chunk's requirement of
                at least one byte of user data, a field does not fit its width,
                ``ppid`` is a name, a :obj:`bool` or a code the field cannot
                carry, or the field after the message identifier is given what
                it cannot hold: a nonzero ``fsn`` with ``B`` set, or a ``ppid``
                with ``B`` clear (:rfc:`8260#section-2.1`).

        Note:
            ``flags_reserved`` and ``reserved`` default to zero, as
            :rfc:`8260#section-2.1` has the sender write both; a parsed chunk's
            are kept as received, and so is a parsed chunk with no user data
            (:meth:`_read_chunk_i_data`).

        .. versionchanged:: 1.10.1

           ``I``, ``U``, ``B`` and ``E`` are taken from a ``flags`` mapping as well, as
           the data model nests them, so a rebuild from its fields keeps them, though
           not the mapping's ``reserved``, which the ``reserved`` field of the chunk
           shadows; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.11.0

           The flags' reserved bits are ``flags_reserved``, taken from a ``flags``
           mapping's ``reserved`` as well, and ``reserved`` is the reserved field after
           the stream identifier, as the data model names both, so a rebuild from its
           fields keeps them (:issue:`3609`).

        """
        if chunk is not None:
            flags_reserved = chunk.flags.reserved
            I = chunk.flags.I  # noqa: E741
            U = chunk.flags.U
            B = chunk.flags.B
            E = chunk.flags.E
            tsn = chunk.tsn
            stream_id = chunk.stream_id
            reserved = chunk.reserved
            mid = chunk.mid
            ppid = chunk.ppid
            fsn = chunk.fsn
            data = chunk.data

        # NOTE: a parsed chunk keeps the empty user data it arrived with (RFC 9260 6.2, #3215).
        if not data and chunk is None:
            raise ProtocolError(f'{self.alias}: [Chunk {code}] invalid data: '
                                f'must be at least one octet, not {data!r}')

        fsn = self._make_uint(fsn, bits=32, name=f'[Chunk {code}] fsn')
        if B and fsn:
            raise ProtocolError(f'{self.alias}: [Chunk {code}] invalid fsn: '
                                f'must be 0 on a first fragment, not {fsn!r}')
        if not B and ppid is not None:
            raise ProtocolError(f'{self.alias}: [Chunk {code}] invalid ppid: '
                                f'must be None on a later fragment, not {ppid!r}')

        return Schema_IDATAChunk(
            type=code,
            flags={
                'reserved': self._make_uint(flags_reserved, bits=4, name=f'[Chunk {code}] flags_reserved'),
                'I': int(I),
                'U': int(U),
                'B': int(B),
                'E': int(E),
            },
            length=self._make_uint(len(data) + 20, bits=16, name=f'[Chunk {code}] length'),
            tsn=self._make_uint(tsn, bits=32, name=f'[Chunk {code}] tsn'),
            stream_id=self._make_uint(stream_id, bits=16, name=f'[Chunk {code}] stream_id'),
            reserved=self._make_uint(reserved, bits=16, name=f'[Chunk {code}] reserved'),
            mid=self._make_uint(mid, bits=32, name=f'[Chunk {code}] mid'),
            ppid=self._make_index(0 if ppid is None else ppid, Enum_PayloadProtocolIdentifier,
                                  bits=32, name=f'[Chunk {code}] ppid') if B else None,
            fsn=None if B else fsn,
            data=data,
        )

    def _make_chunk_pad(self, code: 'Enum_Chunk', chunk: 'Optional[Data_PaddingChunk]' = None, *,
                        flags: 'bytes' = b'\x00',
                        data: 'bytes' = b'',
                        **kwargs: 'Any') -> 'Schema_PaddingChunk':
        """Make SCTP PAD chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            data: padding data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or the
                length does not fit 16 bits.

        """
        if chunk is not None:
            flags = chunk.flags
            data = chunk.data

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        return Schema_PaddingChunk(
            type=code,
            flags=flags,
            length=self._make_uint(len(data) + 4, bits=16, name=f'[Chunk {code}] length'),
            data=data,
        )

    def _make_chunk_forward_tsn(self, code: 'Enum_Chunk', chunk: 'Optional[Data_ForwardTSNChunk]' = None, *,
                                flags: 'bytes' = b'\x00',
                                new_cum_tsn: 'int' = 0,
                                streams: 'Optional[list[Schema_ForwardTSNStream | Data_ForwardTSNStream | tuple[int, int]]]' = None,  # pylint: disable=line-too-long
                                **kwargs: 'Any') -> 'Schema_ForwardTSNChunk':
        """Make SCTP FORWARD TSN chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            new_cum_tsn: new cumulative TSN
            streams: skipped streams, each as a schema, a data model or a
                ``(stream_id, stream_seq)`` pair
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or a field
                or a stream entry's field does not fit its width.

        """
        if chunk is not None:
            flags = chunk.flags
            new_cum_tsn = chunk.new_cum_tsn
            streams = list(chunk.streams)

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        entries = []  # type: list[Schema_ForwardTSNStream]
        for entry in streams or []:
            if isinstance(entry, Schema_ForwardTSNStream):
                entries.append(entry)
                continue
            if isinstance(entry, Data_ForwardTSNStream):
                stream_id, stream_seq = entry.stream_id, entry.stream_seq
            else:
                stream_id, stream_seq = entry
            entries.append(Schema_ForwardTSNStream(
                stream_id=self._make_uint(stream_id, bits=16, name=f'[Chunk {code}] stream_id'),
                stream_seq=self._make_uint(stream_seq, bits=16, name=f'[Chunk {code}] stream_seq'),
            ))

        return Schema_ForwardTSNChunk(
            type=code,
            flags=flags,
            length=self._make_uint(8 + len(entries) * 4, bits=16, name=f'[Chunk {code}] length'),
            new_cum_tsn=self._make_uint(new_cum_tsn, bits=32, name=f'[Chunk {code}] new_cum_tsn'),
            streams=entries,
        )

    def _make_chunk_i_forward_tsn(self, code: 'Enum_Chunk', chunk: 'Optional[Data_IForwardTSNChunk]' = None, *,
                                  flags: 'bytes' = b'\x00',
                                  new_cum_tsn: 'int' = 0,
                                  streams: 'Optional[list[Schema_IForwardTSNStream | Data_IForwardTSNStream | tuple[int, bool, int]]]' = None,  # pylint: disable=line-too-long
                                  **kwargs: 'Any') -> 'Schema_IForwardTSNChunk':
        """Make SCTP I-FORWARD-TSN chunk.

        Args:
            code: chunk type
            chunk: chunk data
            flags: raw chunk flags, as a single byte
            new_cum_tsn: new cumulative TSN
            streams: skipped streams, each as a schema, a data model or a
                ``(stream_id, U, mid)`` triple, whose reserved bits are zero
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed chunk schema.

        Raises:
            ProtocolError: If ``flags`` is **NOT** exactly one byte, or a field
                or a stream entry's field does not fit its width.

        """
        if chunk is not None:
            flags = chunk.flags
            new_cum_tsn = chunk.new_cum_tsn
            streams = list(chunk.streams)

        flags = self._make_octets(flags, size=1, name=f'[Chunk {code}] flags')

        entries = []  # type: list[Schema_IForwardTSNStream]
        for entry in streams or []:
            if isinstance(entry, Schema_IForwardTSNStream):
                entries.append(entry)
                continue
            if isinstance(entry, Data_IForwardTSNStream):
                stream_id, reserved, unordered, mid = entry.stream_id, entry.reserved, entry.U, entry.mid
            else:
                (stream_id, unordered, mid), reserved = entry, 0
            entries.append(Schema_IForwardTSNStream(
                stream_id=self._make_uint(stream_id, bits=16, name=f'[Chunk {code}] stream_id'),
                flags={
                    'reserved': self._make_uint(reserved, bits=15, name=f'[Chunk {code}] reserved'),
                    'U': self._make_uint(unordered, bits=1, name=f'[Chunk {code}] U'),
                },
                mid=self._make_uint(mid, bits=32, name=f'[Chunk {code}] mid'),
            ))

        return Schema_IForwardTSNChunk(
            type=code,
            flags=flags,
            length=self._make_uint(8 + len(entries) * 8, bits=16, name=f'[Chunk {code}] length'),
            new_cum_tsn=self._make_uint(new_cum_tsn, bits=32, name=f'[Chunk {code}] new_cum_tsn'),
            streams=entries,
        )

    def _make_param_donone(self, code: 'Enum_Parameter', param: 'Optional[Data_UnknownParameter]' = None, *,
                           value: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_UnknownParameter':
        """Make SCTP chunk parameter of an unsupported type.

        Args:
            code: parameter type
            param: parameter data
            value: parameter value in :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        if param is not None:
            value = param.value

        return Schema_UnknownParameter(
            type=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Param {code}] length'),
            value=value,
        )

    def _make_param_hbinfo(self, code: 'Enum_Parameter', param: 'Optional[Data_HeartbeatInfoParameter]' = None, *,
                           info: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_HeartbeatInfoParameter':
        """Make SCTP heartbeat info parameter.

        Args:
            code: parameter type
            param: parameter data
            info: sender-specific heartbeat info
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        if param is not None:
            info = param.info

        return Schema_HeartbeatInfoParameter(
            type=code,
            length=self._make_uint(len(info) + 4, bits=16, name=f'[Param {code}] length'),
            info=info,
        )

    def _make_param_ipv4(self, code: 'Enum_Parameter', param: 'Optional[Data_IPv4AddressParameter]' = None, *,
                         address: 'IPv4Address | int | str | bytes' = '0.0.0.0',  # nosec: B104
                         **kwargs: 'Any') -> 'Schema_IPv4AddressParameter':
        """Make SCTP IPv4 address parameter.

        Args:
            code: parameter type
            param: parameter data
            address: IPv4 address of the sending endpoint
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        if param is not None:
            address = param.address

        return Schema_IPv4AddressParameter(
            type=code,
            length=8,
            address=address,
        )

    def _make_param_ipv6(self, code: 'Enum_Parameter', param: 'Optional[Data_IPv6AddressParameter]' = None, *,
                         address: 'IPv6Address | int | str | bytes' = '::',
                         **kwargs: 'Any') -> 'Schema_IPv6AddressParameter':
        """Make SCTP IPv6 address parameter.

        Args:
            code: parameter type
            param: parameter data
            address: IPv6 address of the sending endpoint
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        if param is not None:
            address = param.address

        return Schema_IPv6AddressParameter(
            type=code,
            length=20,
            address=address,
        )

    def _make_param_cookie(self, code: 'Enum_Parameter', param: 'Optional[Data_StateCookieParameter]' = None, *,
                           cookie: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_StateCookieParameter':
        """Make SCTP state cookie parameter.

        Args:
            code: parameter type
            param: parameter data
            cookie: state cookie
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        if param is not None:
            cookie = param.cookie

        return Schema_StateCookieParameter(
            type=code,
            length=self._make_uint(len(cookie) + 4, bits=16, name=f'[Param {code}] length'),
            cookie=cookie,
        )

    def _make_param_unrecognized(self, code: 'Enum_Parameter', param: 'Optional[Data_UnrecognizedParameter]' = None, *,
                                 value: 'bytes' = b'',
                                 **kwargs: 'Any') -> 'Schema_UnrecognizedParameter':
        """Make SCTP unrecognized parameter parameter.

        Args:
            code: parameter type
            param: parameter data
            value: the unrecognized parameter, complete with its type and length
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        if param is not None:
            value = param.value

        return Schema_UnrecognizedParameter(
            type=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Param {code}] length'),
            value=value,
        )

    def _make_param_preservative(self, code: 'Enum_Parameter', param: 'Optional[Data_CookiePreservativeParameter]' = None, *,
                                 increment: 'int' = 0,
                                 **kwargs: 'Any') -> 'Schema_CookiePreservativeParameter':
        """Make SCTP cookie preservative parameter.

        Args:
            code: parameter type
            param: parameter data
            increment: suggested cookie life-span increment, in milliseconds
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        Raises:
            ProtocolError: If ``increment`` does not fit 32 bits.

        """
        if param is not None:
            increment = param.increment

        return Schema_CookiePreservativeParameter(
            type=code,
            length=8,
            increment=self._make_uint(increment, bits=32, name=f'[Param {code}] increment'),
        )

    def _make_param_hostname(self, code: 'Enum_Parameter', param: 'Optional[Data_HostNameAddressParameter]' = None, *,
                             name: 'bytes' = b'\x00',
                             **kwargs: 'Any') -> 'Schema_HostNameAddressParameter':
        """Make SCTP host name address parameter.

        Args:
            code: parameter type
            param: parameter data
            name: host name, including at least one null terminator
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        Raises:
            ProtocolError: If a user-supplied ``name`` is not null-terminated,
                as required by :rfc:`9260#section-3.3.2.1.4`.

        Note:
            A parsed ``param`` carries its name as captured, so a name the
            reader accepted without a terminator rebuilds as read
            (:issue:`1482`). The terminator check applies to ``name`` only.

        """
        if param is not None:
            name = param.name
        elif not name.endswith(b'\x00'):
            raise ProtocolError(f'{self.alias}: [Param {code}] invalid name: '
                                f'must be NUL-terminated, not {name!r}')

        return Schema_HostNameAddressParameter(
            type=code,
            length=self._make_uint(len(name) + 4, bits=16, name=f'[Param {code}] length'),
            name=name,
        )

    def _make_param_addrtypes(self, code: 'Enum_Parameter', param: 'Optional[Data_SupportedAddressTypesParameter]' = None, *,
                              types: 'Optional[list[Enum_Parameter | int]]' = None,
                              **kwargs: 'Any') -> 'Schema_SupportedAddressTypesParameter':
        """Make SCTP supported address types parameter.

        Args:
            code: parameter type
            param: parameter data
            types: supported address types, given as address parameter types,
                each a member or an :obj:`int` code
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        Raises:
            ProtocolError: If an item of ``types`` is not a parameter type,
                as :meth:`_make_param_types` checks.

        """
        if param is not None:
            types = list(param.types)

        types_value = self._make_param_types(types)

        return Schema_SupportedAddressTypesParameter(
            type=code,
            length=self._make_uint(len(types_value) * 2 + 4, bits=16, name=f'[Param {code}] length'),
            types=types_value,
        )

    def _make_param_pad(self, code: 'Enum_Parameter', param: 'Optional[Data_PaddingParameter]' = None, *,
                        data: 'bytes' = b'',
                        **kwargs: 'Any') -> 'Schema_PaddingParameter':
        """Make SCTP padding parameter.

        Args:
            code: parameter type
            param: parameter data
            data: padding data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        Raises:
            ProtocolError: If the length does not fit 16 bits.

        """
        if param is not None:
            data = param.data

        return Schema_PaddingParameter(
            type=code,
            length=self._make_uint(len(data) + 4, bits=16, name=f'[Param {code}] length'),
            data=data,
        )

    def _make_param_extensions(self, code: 'Enum_Parameter', param: 'Optional[Data_SupportedExtensionsParameter]' = None, *,
                               types: 'Optional[list[Enum_Chunk | int]]' = None,
                               **kwargs: 'Any') -> 'Schema_SupportedExtensionsParameter':
        """Make SCTP supported extensions parameter.

        Args:
            code: parameter type
            param: parameter data
            types: chunk types of the supported extensions, each a member or
                an :obj:`int` code
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        Raises:
            ProtocolError: If an item of ``types`` is a :obj:`bool`, a name,
                any other non-:obj:`int`, or a code the 8-bit chunk type field
                cannot carry.

        """
        if param is not None:
            types = list(param.types)

        types_value = [self._make_index(item, Enum_Chunk, bits=8, name='chunk type')
                       for item in types or []]

        return Schema_SupportedExtensionsParameter(
            type=code,
            length=self._make_uint(len(types_value) + 4, bits=16, name=f'[Param {code}] length'),
            types=types_value,
        )

    def _make_param_forward_tsn_supported(self, code: 'Enum_Parameter', param: 'Optional[Data_ForwardTSNSupportedParameter]' = None,
                                          **kwargs: 'Any') -> 'Schema_ForwardTSNSupportedParameter':
        """Make SCTP Forward-TSN-Supported parameter.

        Args:
            code: parameter type
            param: parameter data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed parameter schema.

        """
        return Schema_ForwardTSNSupportedParameter(
            type=code,
            length=4,
        )

    def _make_cause_donone(self, code: 'Enum_CauseCode', cause: 'Optional[Data_UnknownCause]' = None, /, *,
                           value: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_UnknownCause':
        """Make SCTP error cause of an unsupported cause code.

        Args:
            code: error cause code
            cause: error cause data
            value: cause-specific information in :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            value = cause.value

        return Schema_UnknownCause(
            code=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Cause {code}] length'),
            value=value,
        )

    def _make_cause_invalid_stream(self, code: 'Enum_CauseCode', cause: 'Optional[Data_InvalidStreamIdentifierCause]' = None, /, *,
                                   stream_id: 'int' = 0,
                                   reserved: 'bytes' = b'\x00\x00',
                                   **kwargs: 'Any') -> 'Schema_InvalidStreamIdentifierCause':
        """Make SCTP invalid stream identifier error cause.

        Args:
            code: error cause code
            cause: error cause data
            stream_id: stream identifier of the offending DATA chunk
            reserved: reserved field, as two bytes
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        Raises:
            ProtocolError: If ``reserved`` is **NOT** exactly two bytes, or
                ``stream_id`` does not fit 16 bits.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            stream_id = cause.stream_id
            reserved = cause.reserved

        reserved = self._make_octets(reserved, size=2, name=f'[Cause {code}] reserved')

        return Schema_InvalidStreamIdentifierCause(
            code=code,
            length=8,
            stream_id=self._make_uint(stream_id, bits=16, name=f'[Cause {code}] stream_id'),
            reserved=reserved,
        )

    def _make_cause_missing_param(self, code: 'Enum_CauseCode', cause: 'Optional[Data_MissingMandatoryParameterCause]' = None, /, *,
                                  types: 'Optional[list[Enum_Parameter | int]]' = None,
                                  **kwargs: 'Any') -> 'Schema_MissingMandatoryParameterCause':
        """Make SCTP missing mandatory parameter error cause.

        Args:
            code: error cause code
            cause: error cause data
            types: missing parameter types, each a member or an :obj:`int`
                code
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        Raises:
            ProtocolError: If an item of ``types`` is not a parameter type,
                as :meth:`_make_param_types` checks.

        Note:
            The count of missing parameters is derived from ``types`` rather
            than taken as an argument, so that it cannot disagree with the list
            it counts.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            types = list(cause.types)

        types_value = self._make_param_types(types)

        return Schema_MissingMandatoryParameterCause(
            code=code,
            length=self._make_uint(8 + len(types_value) * 2, bits=16, name=f'[Cause {code}] length'),
            num=len(types_value),
            types=types_value,
        )

    def _make_cause_stale_cookie(self, code: 'Enum_CauseCode', cause: 'Optional[Data_StaleCookieCause]' = None, /, *,
                                 staleness: 'int' = 0,
                                 **kwargs: 'Any') -> 'Schema_StaleCookieCause':
        """Make SCTP stale cookie error cause.

        Args:
            code: error cause code
            cause: error cause data
            staleness: measure of staleness, in microseconds
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        Raises:
            ProtocolError: If ``staleness`` does not fit 32 bits.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            staleness = cause.staleness

        return Schema_StaleCookieCause(
            code=code,
            length=8,
            staleness=self._make_uint(staleness, bits=32, name=f'[Cause {code}] staleness'),
        )

    def _make_cause_out_of_resource(self, code: 'Enum_CauseCode', cause: 'Optional[Data_OutOfResourceCause]' = None, /,
                                    **kwargs: 'Any') -> 'Schema_OutOfResourceCause':
        """Make SCTP out of resource error cause.

        Args:
            code: error cause code
            cause: error cause data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        return Schema_OutOfResourceCause(
            code=code,
            length=4,
        )

    def _make_cause_unresolvable_addr(self, code: 'Enum_CauseCode', cause: 'Optional[Data_UnresolvableAddressCause]' = None, /, *,
                                      value: 'bytes' = b'',
                                      **kwargs: 'Any') -> 'Schema_UnresolvableAddressCause':
        """Make SCTP unresolvable address error cause.

        Args:
            code: error cause code
            cause: error cause data
            value: the offending address parameter, complete with its type and
                length
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            value = cause.value

        return Schema_UnresolvableAddressCause(
            code=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Cause {code}] length'),
            value=value,
        )

    def _make_cause_unrecognized_chunk(self, code: 'Enum_CauseCode', cause: 'Optional[Data_UnrecognizedChunkTypeCause]' = None, /, *,
                                       value: 'bytes' = b'',
                                       **kwargs: 'Any') -> 'Schema_UnrecognizedChunkTypeCause':
        """Make SCTP unrecognized chunk type error cause.

        Args:
            code: error cause code
            cause: error cause data
            value: the unrecognized chunk, complete with its type, flags and
                length
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            value = cause.value

        return Schema_UnrecognizedChunkTypeCause(
            code=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Cause {code}] length'),
            value=value,
        )

    def _make_cause_invalid_param(self, code: 'Enum_CauseCode', cause: 'Optional[Data_InvalidMandatoryParameterCause]' = None, /,
                                  **kwargs: 'Any') -> 'Schema_InvalidMandatoryParameterCause':
        """Make SCTP invalid mandatory parameter error cause.

        Args:
            code: error cause code
            cause: error cause data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        return Schema_InvalidMandatoryParameterCause(
            code=code,
            length=4,
        )

    def _make_cause_unrecognized_params(self, code: 'Enum_CauseCode', cause: 'Optional[Data_UnrecognizedParametersCause]' = None, /, *,
                                        value: 'bytes' = b'',
                                        **kwargs: 'Any') -> 'Schema_UnrecognizedParametersCause':
        """Make SCTP unrecognized parameters error cause.

        Args:
            code: error cause code
            cause: error cause data
            value: the unrecognized parameters, complete with their types and
                lengths
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            value = cause.value

        return Schema_UnrecognizedParametersCause(
            code=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Cause {code}] length'),
            value=value,
        )

    def _make_cause_no_user_data(self, code: 'Enum_CauseCode', cause: 'Optional[Data_NoUserDataCause]' = None, /, *,
                                 tsn: 'int' = 0,
                                 **kwargs: 'Any') -> 'Schema_NoUserDataCause':
        """Make SCTP no user data error cause.

        Args:
            code: error cause code
            cause: error cause data
            tsn: TSN of the offending DATA chunk
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        Raises:
            ProtocolError: If ``tsn`` does not fit 32 bits.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            tsn = cause.tsn

        return Schema_NoUserDataCause(
            code=code,
            length=8,
            tsn=self._make_uint(tsn, bits=32, name=f'[Cause {code}] tsn'),
        )

    def _make_cause_cookie_shutdown(self, code: 'Enum_CauseCode', cause: 'Optional[Data_CookieReceivedWhileShuttingDownCause]' = None, /,
                                    **kwargs: 'Any') -> 'Schema_CookieReceivedWhileShuttingDownCause':
        """Make SCTP cookie received while shutting down error cause.

        Args:
            code: error cause code
            cause: error cause data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        return Schema_CookieReceivedWhileShuttingDownCause(
            code=code,
            length=4,
        )

    def _make_cause_restart_addr(self, code: 'Enum_CauseCode', cause: 'Optional[Data_RestartOfAnAssociationWithNewAddressesCause]' = None, /, *,
                                 value: 'bytes' = b'',
                                 **kwargs: 'Any') -> 'Schema_RestartOfAnAssociationWithNewAddressesCause':
        """Make SCTP restart of an association with new addresses error cause.

        Args:
            code: error cause code
            cause: error cause data
            value: the new address parameters, complete with their types and
                lengths
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            value = cause.value

        return Schema_RestartOfAnAssociationWithNewAddressesCause(
            code=code,
            length=self._make_uint(len(value) + 4, bits=16, name=f'[Cause {code}] length'),
            value=value,
        )

    def _make_cause_user_abort(self, code: 'Enum_CauseCode',
                               cause: 'Optional[Data_UserInitiatedAbortCause]' = None, /, *,
                               info: 'bytes' = b'',
                               **kwargs: 'Any') -> 'Schema_UserInitiatedAbortCause':
        """Make SCTP user-initiated abort error cause.

        Args:
            code: error cause code
            cause: error cause data
            info: upper layer abort reason
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            info = cause.info

        return Schema_UserInitiatedAbortCause(
            code=code,
            length=self._make_uint(len(info) + 4, bits=16, name=f'[Cause {code}] length'),
            info=info,
        )

    def _make_cause_protocol_violation(self, code: 'Enum_CauseCode', cause: 'Optional[Data_ProtocolViolationCause]' = None, /, *,
                                       info: 'bytes' = b'',
                                       **kwargs: 'Any') -> 'Schema_ProtocolViolationCause':
        """Make SCTP protocol violation error cause.

        Args:
            code: error cause code
            cause: error cause data
            info: additional information
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed error cause schema.

        .. versionchanged:: 1.10.1

           ``code`` is positional-only, so the data model's own ``code`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if cause is not None:
            info = cause.info

        return Schema_ProtocolViolationCause(
            code=code,
            length=self._make_uint(len(info) + 4, bits=16, name=f'[Cause {code}] length'),
            info=info,
        )

    def _get_payload(self) -> 'bytes':
        """Get payload of the packet.

        SCTP has no payload field in its header schema -- user data travels
        inside DATA and I-DATA chunks -- so this returns the user data of the
        *first* such chunk found by :meth:`self.read <SCTP.read>`, which is also
        the chunk whose payload protocol identifier selects the next layer.
        Should the packet carry neither, an empty :obj:`bytes` is returned and
        the next layer resolves to
        :class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload`.

        Returns:
            Payload of the packet as :obj:`bytes`.

        """
        return self._payload

    def _make_sctp_chunk(self, code: 'Enum_Chunk', chunk: 'Optional[Data_Chunk]' = None,
                         **kwargs: 'Any') -> 'Schema_Chunk':
        """Dispatch to the chunk constructor registered for ``code``.

        Args:
            code: SCTP chunk type.
            chunk: Chunk data, if constructing from a parsed data model.
            **kwargs: Arbitrary keyword arguments for the constructor.

        Returns:
            Constructed chunk schema.

        Raises:
            UnexpectedKeyword: If a keyword is none the ``_make_chunk_*``
                method for ``code`` declares (:issue:`3572`).

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

        """
        name = self._lookup_registry(self.__chunk__, code)
        if isinstance(name, str):
            meth_name = f'_make_chunk_{name}'
            meth = cast('ChunkConstructor',
                        getattr(self, meth_name, self._make_chunk_donone))
        else:
            meth = name[1]
        # NOTE: A generic mapping builds by its fields as keywords, as the list form's pair does (#4196).
        if isinstance(chunk, collections.abc.Mapping) and not isinstance(chunk, Data):
            # NOTE: An explicit keyword would override the mapping's key of its name, but no caller passes both.
            chunk, kwargs = None, {**chunk, **kwargs}
        self._check_builder(meth, kwargs, name=f'[Chunk {code}]', positional=2)
        self._check_builder(meth, chunk, name=f'[Chunk {code}]', positional=2, whole=True)
        chunk = self._fill_item(meth, chunk, positional=2)
        return _restore_padding(chunk, meth(code, chunk, **kwargs))

    def _read_sctp_parameters(self, schemas: 'list[Schema_Parameter]') -> 'Parameters':
        """Read SCTP chunk parameter list.

        Args:
            schemas: Parsed parameter schemas.

        Returns:
            Extracted SCTP chunk parameters.

        .. versionchanged:: 1.10.0

           An item whose Length disagrees with its fields, which the list warns
           of and ends where that Length says, is read from its fields rather
           than refused, and its data keeps the octets the Length declares for
           the rebuild to write, through :func:`_keep_read` (:issue:`3259`).

        """
        parameters = OrderedMultiDict()  # type: Parameters

        for schema in schemas:
            code = schema.type
            name = self._lookup_registry(self.__parameter__, code)

            if isinstance(name, str):
                meth_name = f'_read_param_{name}'
                meth = cast('ParameterParser',
                            getattr(self, meth_name, self._read_param_donone))
            else:
                meth = name[0]
            parameters.add(code, _keep_read(schema, meth(schema, parameters=parameters)))
        return parameters

    def _make_sctp_parameters(self, parameters: 'list[Schema_Parameter | tuple[Enum_Parameter | int, dict[str, Any]] | bytes] | Parameters | bytes') -> 'list[Schema_Parameter | bytes]':  # pylint: disable=line-too-long
        """Make chunk parameters for SCTP.

        Args:
            parameters: SCTP chunk parameters, or the octets of a parameter area
                kept raw, which the chunk's ``padding`` follows (:issue:`3221`).

        Returns:
            Constructed parameter schemas.

        Raises:
            ProtocolError: If the type of a parameter, given in a ``(type,
                kwargs)`` pair or as the key of a container, is a name, a
                :obj:`bool` or a code its field cannot carry, or if a parameter
                given as raw octets is empty (:issue:`2723`); or, on a
                construction, if a parameter's ``__declared__`` octets read as
                other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            TypeError: If ``parameters`` is not :obj:`bytes`, a :obj:`list` or a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        .. versionchanged:: 1.13.0

           Refuses ``parameters`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        if isinstance(parameters, bytes):
            return [parameters] if parameters else []

        self._check_collection(parameters, name='parameters', also='bytes')
        parameters_list = []  # type: list[Schema_Parameter | bytes]

        if isinstance(parameters, list):
            for schema in parameters:
                if isinstance(schema, bytes) and not schema:
                    raise ProtocolError(f'{self.alias}: invalid parameter: {schema!r} holds no type field')
                if isinstance(schema, (bytes, Schema)):
                    parameters_list.append(schema)
                else:
                    kind, args = cast('tuple[Enum_Parameter | int, dict[str, Any]]', schema)
                    code = self._make_index(kind, Enum_Parameter, bits=16, name='parameter type')
                    parameters_list.append(self._make_sctp_parameter(code, None, **args))
            return _last_item_only(parameters_list)

        # NOTE: One whose Length disagreed with its fields is the octets that Length declared (#3259),
        # which a construction reads again, as a HEARTBEAT's reads every type (#3519).
        for key, parameter in parameters.items(multi=True):
            code = self._make_index(key, Enum_Parameter, bits=16, name='parameter type')
            declared = check_declared(
                parameter, f'{self.alias}: [Param {code}]',
                functools.partial(self._reread_listed, Enum_Chunk.Heartbeat_Request, 'parameters'),
                lambda read, code=code: self._make_sctp_parameter(code, read).pack())
            parameters_list.append(declared or self._make_sctp_parameter(code, parameter))
        return _last_item_only(parameters_list)

    def _make_sctp_parameter(self, code: 'Enum_Parameter', parameter: 'Optional[Data_Parameter]' = None,
                             **kwargs: 'Any') -> 'Schema_Parameter':
        """Dispatch to the parameter constructor registered for ``code``.

        Args:
            code: SCTP chunk parameter type.
            parameter: Parameter data, if constructing from a parsed data model.
            **kwargs: Arbitrary keyword arguments for the constructor.

        Returns:
            Constructed parameter schema.

        Raises:
            UnexpectedKeyword: If a keyword is none the ``_make_param_*``
                method for ``code`` declares (:issue:`3572`).

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

        """
        name = self._lookup_registry(self.__parameter__, code)
        if isinstance(name, str):
            meth_name = f'_make_param_{name}'
            meth = cast('ParameterConstructor',
                        getattr(self, meth_name, self._make_param_donone))
        else:
            meth = name[1]
        self._check_builder(meth, kwargs, name=f'[Param {code}]', positional=2)
        self._check_builder(meth, parameter, name=f'[Param {code}]', positional=2, whole=True)
        parameter = self._fill_item(meth, parameter, positional=2)
        return _restore_padding(parameter, meth(code, parameter, **kwargs))

    def _read_sctp_causes(self, schemas: 'list[Schema_ErrorCause]') -> 'Causes':
        """Read SCTP error cause list.

        Args:
            schemas: Parsed error cause schemas.

        Returns:
            Extracted SCTP error causes.

        Raises:
            ProtocolError: On a construction, if a cause's reserved bit is set,
                unless the engine :data:`~pcapkit.utilities.config.MIMIC` names
                accepts it (:ref:`mimic-mode-sctp`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a cause's reserved bit
                is set, unless that engine accepts it.

        .. versionchanged:: 1.10.0

           An item whose Length disagrees with its fields, which the list warns
           of and ends where that Length says, is read from its fields rather
           than refused, and its data keeps the octets the Length declares for
           the rebuild to write, through :func:`_keep_read` (:issue:`3259`).

        .. versionchanged:: 1.13.0

           An Invalid Stream Identifier cause's Reserved set
           (:rfc:`9260#section-3.3.10.1`) is warned of, and refused on a
           construction (:issue:`4323`).

        """
        causes = OrderedMultiDict()  # type: Causes

        for schema in schemas:
            code = schema.code
            name = self._lookup_registry(self.__cause__, code)
            # NOTE: A cause is a schema nested in its chunk, so its reserved bits are checked here (#4323).
            check_rules(schema, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved),
                        tag=f'[Cause {code}] ')

            if isinstance(name, str):
                meth_name = f'_read_cause_{name}'
                meth = cast('CauseParser',
                            getattr(self, meth_name, self._read_cause_donone))
            else:
                meth = name[0]
            causes.add(code, _keep_read(schema, meth(schema, causes=causes)))
        return causes

    def _make_sctp_causes(self, causes: 'list[Schema_ErrorCause | tuple[Enum_CauseCode | int, dict[str, Any]] | bytes] | Causes | bytes') -> 'list[Schema_ErrorCause | bytes]':  # pylint: disable=line-too-long
        """Make error causes for SCTP.

        Args:
            causes: SCTP error causes, or the octets of a cause area kept raw,
                which the chunk's ``padding`` follows (:issue:`3221`).

        Returns:
            Constructed error cause schemas.

        Raises:
            ProtocolError: If the code of an error cause, given in a ``(code,
                kwargs)`` pair or as the key of a container, is a name, a
                :obj:`bool` or a code its field cannot carry, or if an error
                cause given as raw octets is empty (:issue:`2723`); or, on a
                construction, if a cause's ``__declared__`` octets read as other
                fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            TypeError: If ``causes`` is not :obj:`bytes`, a :obj:`list` or a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        .. versionchanged:: 1.13.0

           Refuses ``causes`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        if isinstance(causes, bytes):
            return [causes] if causes else []

        self._check_collection(causes, name='causes', also='bytes')
        causes_list = []  # type: list[Schema_ErrorCause | bytes]

        if isinstance(causes, list):
            for schema in causes:
                if isinstance(schema, bytes) and not schema:
                    raise ProtocolError(f'{self.alias}: invalid error cause: {schema!r} holds no code field')
                if isinstance(schema, (bytes, Schema)):
                    causes_list.append(schema)
                else:
                    kind, args = cast('tuple[Enum_CauseCode | int, dict[str, Any]]', schema)
                    code = self._make_index(kind, Enum_CauseCode, bits=16, name='cause code')
                    causes_list.append(self._make_sctp_cause(code, None, **args))
            return _last_item_only(causes_list)

        # NOTE: One whose Length disagreed with its fields is the octets that Length declared (#3259),
        # which a construction reads again (#3519).
        for key, cause in causes.items(multi=True):
            code = self._make_index(key, Enum_CauseCode, bits=16, name='cause code')
            declared = check_declared(
                cause, f'{self.alias}: [Cause {code}]',
                functools.partial(self._reread_listed, Enum_Chunk.Operation_Error, 'error'),
                lambda read, code=code: self._make_sctp_cause(code, read).pack())
            causes_list.append(declared or self._make_sctp_cause(code, cause))
        return _last_item_only(causes_list)

    def _make_sctp_cause(self, code: 'Enum_CauseCode', cause: 'Optional[Data_ErrorCause]' = None, /,
                         **kwargs: 'Any') -> 'Schema_ErrorCause':
        """Dispatch to the error cause constructor registered for ``code``.

        Args:
            code: SCTP error cause code.
            cause: Cause data, if constructing from a parsed data model.
            **kwargs: Arbitrary keyword arguments for the constructor.

        Returns:
            Constructed error cause schema.

        Raises:
            UnexpectedKeyword: If a keyword is none the ``_make_cause_*``
                method for ``code`` declares (:issue:`3572`).

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

        """
        name = self._lookup_registry(self.__cause__, code)
        if isinstance(name, str):
            meth_name = f'_make_cause_{name}'
            meth = cast('CauseConstructor',
                        getattr(self, meth_name, self._make_cause_donone))
        else:
            meth = name[1]
        self._check_builder(meth, kwargs, name=f'[Cause {code}]', positional=2)
        self._check_builder(meth, cause, name=f'[Cause {code}]', positional=2, whole=True)
        cause = self._fill_item(meth, cause, positional=2)
        return _restore_padding(cause, meth(code, cause, **kwargs))

    def _make_nested_length(self, base: 'int', items: 'Sequence[Schema_Parameter | Schema_ErrorCause | bytes]',  # pylint: disable=line-too-long
                            declared: 'Optional[int]' = None) -> 'int':
        """Compute the length of a chunk carrying a nested parameter or error
        cause list.

        Per :rfc:`9260#section-3.2`, the chunk length counts the padding of
        every nested item except the last. The RFC also asks receivers to
        accept a length that counts the last item's padding too, so a parsed
        chunk declaring that longer form keeps it.

        Args:
            base: size of the chunk's fixed-length fields, including the
                four-byte chunk header
            items: constructed nested items; a raw :obj:`bytes` item is
                counted as given
            declared: chunk length declared by the parsed chunk being
                rebuilt, if any

        Returns:
            Chunk length. A raw last item is counted whole, unless the parsed
            chunk declared up to three octets fewer: the octets a parameter's
            Length declared end with its padding, which that length may leave
            out (:issue:`3259`).

        """
        sizes = [len(item) if isinstance(item, bytes) else len(item.pack()) for item in items]
        padded = base + sum(sizes)
        if not items or declared == padded:
            return padded
        if isinstance(items[-1], bytes):
            return declared if declared is not None and padded - 3 <= declared < padded else padded
        return padded - max(sizes[-1] - items[-1].length, 0)

    def _make_param_types(self, types: 'Optional[list[Enum_Parameter | int]]') -> 'list[Enum_Parameter]':
        """Resolve a list of parameter types.

        Shared by :meth:`_make_param_addrtypes` and
        :meth:`_make_cause_missing_param`, whose ``types`` both list
        parameter types.

        Args:
            types: parameter types, each given as a
                :class:`~pcapkit.const.sctp.parameter.Parameter` member or an
                :obj:`int` code

        Returns:
            The :class:`~pcapkit.const.sctp.parameter.Parameter` member each
            item resolves to with ``get``, or the code itself where no member
            holds it.

        Raises:
            ProtocolError: If an item is a :obj:`bool` (:issue:`2288`), a name,
                any other non-:obj:`int`, or a code the 16-bit parameter type
                field cannot carry (:issue:`2594`).

        """
        return [self._make_index(item, Enum_Parameter, bits=16, name='parameter type')
                for item in types or []]

    def _reread_chunk(self, octets: 'bytes') -> 'Optional[Data_Chunk]':
        """Read the octets of one chunk as a packet holding them alone reads them.

        Args:
            octets: Octets of the chunk.

        Returns:
            The first chunk they read as, or :data:`None` where they
            read as none.

        .. versionadded:: 1.10.0

        """
        # NOTE: Written out, with nothing after them, so that a capture's cut stays one; the header is zeros.
        packet = type(self)(bytes(12) + octets)
        return next((chunk for _, chunk in packet.info.chunks.items(multi=True)), None)

    def _reread_listed(self, chunk: 'Enum_Chunk | int', name: 'str', octets: 'bytes') -> 'Any':
        """Read the octets of one parameter or error cause as a chunk holding them alone reads them.

        Args:
            chunk: Type of the chunk, a HEARTBEAT or an ERROR.
            name: Name of its list in the chunk's data.
            octets: Octets of the item.

        Returns:
            The first item they read as, or :data:`None` where they read as
            none, or the chunk keeps them raw.

        .. versionadded:: 1.10.0

        """
        items = getattr(self._reread_chunk(struct.pack('!BBH', chunk, 0, 4 + len(octets)) + octets), name, None)
        listed = items if isinstance(items, OrderedMultiDict) else OrderedMultiDict()
        return next((item for _, item in listed.items(multi=True)), None)
