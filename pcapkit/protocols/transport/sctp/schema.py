# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for stream control transmission protocol"""

import io
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.apptype import AppType as Enum_AppType
from pcapkit.const.reg.apptype import TransportProtocol as Enum_TransportProtocol
from pcapkit.const.sctp.cause_code import CauseCode as Enum_CauseCode
from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter
from pcapkit.const.sctp.payload_protocol_identifier import \
    PayloadProtocolIdentifier as Enum_PayloadProtocolIdentifier
from pcapkit.corekit.fields.collections import LengthMismatch, ListField, OptionField
from pcapkit.corekit.fields.ipaddress import IPv4AddressField, IPv6AddressField
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField, SchemaField
from pcapkit.corekit.fields.numbers import EnumField, PortEnumField, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField, PaddingField
from pcapkit.corekit.schema.declared_length import declared_octets
from pcapkit.corekit.schema.entries import whole_entries
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.corekit.schema.short_read import carry_cut, cut_at, record_cut
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING
from pcapkit.utilities.warnings import hold_warnings

__all__ = [
    'SCTP',

    'PaddedOptionField', 'NestedOptionField', 'ChunkListField',

    'Chunk',
    'UnknownChunk', 'DATAChunk', 'INITChunk', 'INITACKChunk', 'SACKChunk',
    'HeartbeatChunk', 'HeartbeatACKChunk', 'AbortChunk', 'ShutdownChunk',
    'ShutdownACKChunk', 'ErrorChunk', 'CookieEchoChunk', 'CookieACKChunk',
    'ShutdownCompleteChunk', 'IDATAChunk', 'PaddingChunk', 'ForwardTSNChunk',
    'IForwardTSNChunk',

    'GapAckBlock', 'ForwardTSNStream', 'IForwardTSNStream',

    'Parameter',
    'UnknownParameter', 'HeartbeatInfoParameter', 'IPv4AddressParameter',
    'IPv6AddressParameter', 'StateCookieParameter', 'UnrecognizedParameter',
    'CookiePreservativeParameter', 'HostNameAddressParameter',
    'SupportedAddressTypesParameter', 'PaddingParameter', 'SupportedExtensionsParameter',
    'ForwardTSNSupportedParameter',

    'ErrorCause',
    'UnknownCause', 'InvalidStreamIdentifierCause', 'MissingMandatoryParameterCause',
    'StaleCookieCause', 'OutOfResourceCause', 'UnresolvableAddressCause',
    'UnrecognizedChunkTypeCause', 'InvalidMandatoryParameterCause',
    'UnrecognizedParametersCause', 'NoUserDataCause',
    'CookieReceivedWhileShuttingDownCause',
    'RestartOfAnAssociationWithNewAddressesCause', 'UserInitiatedAbortCause',
    'ProtocolViolationCause',
]

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import IO, Any, Callable, Literal, Optional, Type

    from pcapkit.corekit.fields.collections import LengthMimic
    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing import TypedDict

    class DATAChunkFlags(TypedDict):
        """SCTP DATA chunk flags."""

        #: Reserved bits.
        reserved: int
        #: (I)mmediate bit, i.e., request a SACK chunk without delay.
        I: int
        #: (U)nordered bit, i.e., no stream sequence number is assigned.
        U: int
        #: (B)eginning fragment bit.
        B: int
        #: (E)nding fragment bit.
        E: int

    class TBitFlags(TypedDict):
        """SCTP chunk flags carrying only the T bit, i.e., ABORT and
        SHUTDOWN COMPLETE chunks."""

        #: Reserved bits.
        reserved: int
        #: T bit, i.e., the verification tag has been reflected.
        T: int

    class IForwardTSNStreamFlags(TypedDict):
        """SCTP I-FORWARD-TSN chunk stream entry flags."""

        #: Reserved bits.
        reserved: int
        #: (U)nordered bit, i.e., the message identifier counts unordered
        #: messages.
        U: int


def padding_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the trailing padding of an SCTP type-length-value structure.

    Chunks, chunk parameters and error causes are all padded with all-zero
    bytes to a multiple of four bytes, and per :rfc:`9260#section-3.2` that
    padding is **not** counted in the ``length`` field. The padding is still
    on the wire, though, so it has to be consumed for the enclosing list to
    stay aligned.

    Args:
        pkt: Packet data.

    Returns:
        Number of padding bytes the ``length`` calls for. A final chunk captured
        without (all of) its padding, although :rfc:`9260#section-3.2` has the
        sender pad every chunk, reads short, which :meth:`Schema.unpack
        <pcapkit.protocols.schema.Schema.unpack>` records so that
        :meth:`Schema.pack <pcapkit.protocols.schema.Schema.pack>` writes
        back only the octets read, and :class:`PaddedOptionField` lets it parse
        (:issue:`2680`). When packing, it is clamped to the ``__padding__``
        width :func:`pre_pack_padding` hands over, so such a chunk rebuilt from
        its data model is short of its padding as well (:issue:`1474`).

    """
    length = pkt.get('length') or 0
    padding = pad_length(length, 4)

    width = pkt.get('__padding__')
    if isinstance(width, int) and width >= 0:
        padding = min(padding, width)
    return padding


def pre_pack_padding(schema: 'Schema', packet: 'dict[str, Any]') -> 'None':
    """Hand a schema's recorded padding width to :func:`padding_length`.

    Args:
        schema: Chunk, parameter or error cause being packed.
        packet: Packet data, shared with the enclosing and sibling schemas.

    A schema whose padding was captured short -- only the last chunk of a
    packet can be -- carries the width as captured under ``__padding__`` in its
    ``__dict__``, set by ``_restore_padding`` in
    :mod:`pcapkit.protocols.transport.sctp.protocol` from the chunk's ``padding`` as
    parsed (:issue:`1474`). The key is written to
    ``packet`` for *every* schema, ``None`` when there is no record, since
    :meth:`Schema.pack <pcapkit.protocols.schema.Schema.pack>` shares one
    ``packet`` mapping across siblings and a record left behind by one would
    otherwise shorten the padding of the next.

    """
    packet['__padding__'] = schema.__dict__.get('__padding__')


def padded_length(item: 'Schema') -> 'int':
    """Return the octets a chunk, parameter or error cause takes, as its Length declares them.

    Args:
        item: Chunk, parameter or error cause unpacked schema.

    Returns:
        Its ``length``, which counts its header but not its padding, padded to
        four octets [:rfc:`9260#section-3.2`]; the
        :class:`~pcapkit.corekit.fields.collections.OptionField` of the list
        ends each item there (:issue:`3236`, :issue:`3259`).

    .. versionadded:: 1.10.0

    """
    length = cast('int', item['length'])
    return length + pad_length(length, 4)


def _field_octets(item: 'Schema') -> 'Optional[int]':
    """Return the octets an item's fields take before its padding, where they were read whole.

    Args:
        item: Chunk, parameter or error cause unpacked schema, by its fields.

    Returns:
        Those octets, which its ``length`` counts where it agrees with them
        (:rfc:`9260#section-3.2`); :data:`None` where the data ends inside one
        of those fields rather than in the ``padding`` (:issue:`3341`). A
        :class:`NestedOptionField` counts up to the end of the chunk's
        ``length``, as the rest of its span is the chunk's padding
        (:func:`nested_length`, :issue:`3350`).

    """
    record = cut_at(item)
    if record is not None and record.field != 'padding':
        return None
    octets = 0
    for name, buffer in item.__buffer__.items():
        field = item.__fields__[name]
        if isinstance(field, NestedOptionField):
            octets += min(len(buffer), max(cast('int', item['length']) - field.base, 0))
        elif name != 'padding':
            octets += len(buffer)
    return octets


def _overruns(item: 'Schema', mismatch: 'LengthMismatch', bound: 'int') -> 'bool':
    """Whether Wireshark reads an item's fields, its padding aside, past the octets it hands the item.

    Args:
        item: Chunk, parameter or error cause unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.
        bound: Octets Wireshark hands the item to read it within.

    Returns:
        Whether the fields, less the padding the item's Length gives it, run
        past ``bound``, so that reading them throws (:issue:`3296`).

    """
    return mismatch.fields - pad_length(cast('int', item['length']), 4) > bound


def chunk_length_mimic(engine: 'str', chunk: 'Schema', mismatch: 'LengthMismatch',
                       ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with a chunk whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        chunk: Chunk unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-sctp` lists for each engine: each reads
        it silently, but Wireshark refuses a SACK or SHUTDOWN whose fields it
        reads past its Length (:issue:`3296`), or past the octets left of a last
        chunk the capture cuts inside its padding (:issue:`3369`).

    .. versionadded:: 1.10.0

    """
    if engine != 'wireshark':
        return 'accept'

    # NOTE: ``dissect_sack_chunk`` reads the blocks and TSNs its counts give, and
    # ``dissect_shutdown_chunk`` its TSN, with no check of the Length first.
    if chunk['type'] == Enum_Chunk.Selective_Acknowledgement:
        wanted = 16 + 4 * (cast('int', chunk['num_gap_blocks'] or 0) + cast('int', chunk['num_dup_tsn'] or 0))
    elif chunk['type'] == Enum_Chunk.Shutdown:
        wanted = 8
    else:
        return 'accept'
    return 'refuse' if wanted > min(mismatch.declared, mismatch.left) else 'accept'


def parameter_length_mimic(engine: 'str', param: 'Schema', mismatch: 'LengthMismatch',
                           ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an INIT or INIT ACK parameter whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-sctp` lists for each engine: Wireshark
        reads it silently, but flags the padding of the last and refuses one
        whose fields it reads past what it hands the parameter, Scapy frames one
        its classes fix the fields of by them, and DPKT reads no parameter
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    """
    if engine == 'wireshark':
        # NOTE: ``dissect_parameters`` hands each its padded Length, the last what is left of the chunk's
        # Length, and ``dissect_parameter`` flags the last one's padding with ``ei_sctp_parameter_padding``.
        bound = min(mismatch.declared, mismatch.left)
        if _overruns(param, mismatch, bound):
            return 'refuse'
        return None if bound == mismatch.left and bound > cast('int', param['length']) else 'accept'
    return _scapy_parameter(engine, param, mismatch)


def heartbeat_parameter_length_mimic(engine: 'str', param: 'Schema', mismatch: 'LengthMismatch',
                                     ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with a HEARTBEAT or HEARTBEAT ACK parameter whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        As :func:`parameter_length_mimic` returns, but that Wireshark reads the
        first parameter alone, within the chunk's value, as
        ``dissect_heartbeat_chunk`` hands ``dissect_parameter`` the value as its
        last parameter: it refuses one whose fields run past the value, flags
        one its value outlasts, and leaves those after it as unset
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    """
    if engine == 'wireshark':
        if mismatch.offset:
            return None
        if _overruns(param, mismatch, mismatch.left):
            return 'refuse'
        return None if cast('int', param['length']) < mismatch.left else 'accept'
    return _scapy_parameter(engine, param, mismatch)


def _scapy_parameter(engine: 'str', param: 'Schema', mismatch: 'LengthMismatch',
                     ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what DPKT or Scapy does with a parameter whose Length disagrees with its fields.

    Args:
        engine: The engine named, other than Wireshark.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        :data:`None` for DPKT, which reads no parameter; for Scapy,
        ``'fields'`` where ``ChunkParamField`` picks a class of fixed fields,
        whose ``extract_padding`` hands the rest on, otherwise ``'accept'``, as
        where those fields run past the list, which leaves Scapy the rest as
        ``Raw`` (:issue:`3296`).

    """
    if engine != 'scapy':
        return None
    if mismatch.fields <= mismatch.left and param['type'] in (
            Enum_Parameter.IPv4_Address, Enum_Parameter.IPv6_Address,
            Enum_Parameter.Cookie_Preservative, Enum_Parameter.Forward_TSN_supported):
        return 'fields'
    return 'accept'


def cause_length_mimic(engine: 'str', cause: 'Schema', mismatch: 'LengthMismatch',
                       ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an error cause whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        cause: Error cause unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-sctp` lists for each engine: Wireshark
        reads it silently but refuses one its fields overrun, as
        ``dissect_error_cause`` flags none; neither DPKT nor Scapy reads a cause
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    """
    if engine == 'wireshark':
        return 'refuse' if _overruns(cause, mismatch, min(mismatch.declared, mismatch.left)) else 'accept'
    return None


def bounded(length: 'Callable[[dict[str, Any]], int]') -> 'Callable[[dict[str, Any]], int]':
    """Clamp a list field's computed length to the bytes actually available.

    Args:
        length: Callback computing the field's nominal length.

    Returns:
        A callback returning that length, never exceeding the bytes left in the
        enclosing structure.

    A count field and the list it counts can disagree on a malformed packet, and
    :meth:`ListField.unpack <pcapkit.corekit.fields.collections.ListField.unpack>`
    subtracts the *parsed* size of each item from its budget -- so a
    :class:`~pcapkit.corekit.fields.misc.SchemaField` item that runs out of bytes
    parses to nothing, subtracts nothing, and the loop never terminates. Clamping
    to the bytes on hand turns that hang into a short list, which the read
    handlers then reject against the declared length.

    Only list fields are wrapped: :meth:`ListField.pack
    <pcapkit.corekit.fields.collections.ListField.pack>` ignores the length
    entirely, so clamping cannot truncate anything on construction.

    """
    def callback(pkt: 'dict[str, Any]') -> 'int':
        value = length(pkt)
        remaining = pkt.get('__length__')
        if isinstance(remaining, int) and remaining >= 0:
            return min(value, remaining)
        return value
    return callback


def nested_length(base: 'int') -> 'Callable[[dict[str, Any]], int]':
    """Build a length callback for a chunk's nested type-length-value list.

    Args:
        base: Size of the chunk's fixed-length fields, including the four-byte
            chunk header.

    Returns:
        A callback returning the size of the chunk's nested list *including* the
        chunk's own trailing padding.

    The chunks that carry a nested list -- INIT, INIT ACK, HEARTBEAT,
    HEARTBEAT ACK, ABORT and ERROR -- fold the chunk's trailing padding into the
    nested list's own span, which parsing and construction each need for a
    reason of their own:

    * On parsing, a sender is allowed by :rfc:`9260#section-3.2` to leave the
      final parameter's padding out of the chunk length, so the padding has to
      be consumed whether or not the length accounts for it. Folding it into the
      list's span does that, while :class:`NestedOptionField` keeps every item
      within the chunk's ``length`` itself. The last chunk of a packet may omit
      that padding altogether, so the chunks wrap this callback in
      :func:`bounded`: the span then ends with the data, and the final parameter
      or cause reads only the padding that is there (:issue:`1479`), recording
      the cut (:issue:`2680`).
    * On construction, a padding field after the list could not compute its own
      size: :meth:`Schema.pack <pcapkit.protocols.schema.Schema.pack>` passes
      one shared ``packet`` mapping down into the nested schemas, and each
      nested parameter overwrites ``packet['length']`` with *its* length, so a
      trailing field would size itself from the last parameter rather than from
      the chunk. Folding avoids the question: every nested parameter packs its
      own padding, the last one's included, so the list already ends on a
      four-byte boundary whether or not the chunk length counts that final
      padding. Only a list holding no nested schema, as one kept raw or one
      rebuilt from the octets its items' Lengths declared does, has its
      chunk's padding as a field of its own (:func:`raw_padding_length`).

    """
    def callback(pkt: 'dict[str, Any]') -> 'int':
        length = pkt.get('length') or 0
        return max(length - base + pad_length(length, 4), 0)
    return callback


def entries_length(base: 'int', width: 'int') -> 'Callable[[dict[str, Any]], int]':
    """Build a length callback for a chunk's list of fixed-width entries.

    Args:
        base: Size of the chunk's fixed-length fields, including the four-byte
            chunk header.
        width: Octets of each entry.

    Returns:
        A callback returning the octets of the list.

    The callback raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` for a
    chunk ``length`` that leaves part of an entry, which
    :class:`~pcapkit.corekit.fields.collections.ListField` would otherwise refuse
    with a :exc:`~pcapkit.utilities.exceptions.FieldValueError`, logged even
    where the refusal is handled, as :issue:`2694` found for MH. A ``length``
    short of ``base`` is left to the chunk's parser, which refuses it.

    .. versionadded:: 1.7.0

    """
    def callback(pkt: 'dict[str, Any]') -> 'int':
        length = (pkt.get('length') or 0) - base
        if length > 0 and length % width:
            raise ProtocolError(f'SCTP: [Chunk {pkt["type"]}] invalid length: {pkt["length"]}, '
                                f'not a whole number of {width}-octet entries')
        return max(length, 0)
    return callback


class PaddedOptionField(OptionField):
    """List of chunks, parameters or error causes, the last of which may be cut
    inside its trailing padding.

    :meth:`OptionField.unpack <pcapkit.corekit.fields.collections.OptionField.unpack>`
    refuses an item that reads past the end of the data (:issue:`1325`). The
    last chunk of a packet may lack (some of) its padding, though, and so may
    the last parameter or cause of that chunk, which share it
    (:func:`nested_length`). An item's ``length`` leaves its padding out and
    the receiver ignores it (:rfc:`9260#section-3.2`), and
    :class:`ChunkListField` hands on only chunks whose ``length`` octets are
    all present, so an item short of its padding alone is cut rather than
    overrun. It records that as a short read of its ``padding``, and is kept
    (:issue:`2680`); one whose fields disagree with its Length is reported and
    rebuilt as with its padding present (:issue:`3341`, :issue:`3350`), a last
    chunk whose Length ends inside fields the data ends inside too
    (:issue:`3369`).

    """

    def _accepts_short_read(self, option: 'Schema') -> 'bool':
        """Whether ``option`` read short inside its trailing padding alone.

        Args:
            option: Item just unpacked, which read short.

        Returns:
            Whether the short read :meth:`Schema.unpack
            <pcapkit.protocols.schema.Schema.unpack>` recorded is of the
            item's ``padding``.

        """
        record = cut_at(option)
        return record is not None and record.field == 'padding'

    def _read_by_length(self, file: 'Any', option: 'Schema', schema: 'Type[Schema]',
                        packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str') -> 'Schema':
        """Take the octets an item's Length declares, and its padding.

        Args:
            file: Stream the item was read from, just past its fields.
            option: Item just unpacked.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the item begins at.
            length: Octets of the area left from there.
            where: The item's code and offset, for a message.

        Returns:
            ``option`` as read where its fields take its Length and its padding
            alone runs past the octets left, as a last chunk, parameter or cause
            cut inside its padding (:issue:`2680`); as :meth:`_read_cut` takes
            it where its fields, read whole, disagree with that Length
            (:issue:`3341`, :issue:`3350`), or run past it and the data ends
            inside them (:issue:`3369`); otherwise as
            :meth:`OptionField._read_by_length
            <pcapkit.corekit.fields.collections.OptionField._read_by_length>`
            takes it (:issue:`3236`), read with no padding where an engine
            frames it by its fields (:issue:`3296`).

        Raises:
            ProtocolError: As :meth:`_read_cut` and :meth:`OptionField._read_by_length
                <pcapkit.corekit.fields.collections.OptionField._read_by_length>`
                refuse a Length disagreeing with the fields.

        Warns:
            ProtocolWarning: As :meth:`_read_cut` and :meth:`OptionField._read_by_length
                <pcapkit.corekit.fields.collections.OptionField._read_by_length>`
                report a Length disagreeing with the fields.

        .. versionadded:: 1.10.0

        """
        declared = cast('int', option['length'])
        if declared <= length < declared + pad_length(declared, 4):
            # NOTE: Within its container's Length, only a cut ends the list inside the item's padding: one whose fields
            # disagree with its Length reads as with the padding, the data ending in them or not (#3341, #3350, #3369).
            if _field_octets(option) != declared and self._inside(self._length - length + declared):
                return self._read_cut(file, option, schema, packet, offset, length, where)
            if declared <= file.tell() - offset:
                return option
        option = super()._read_by_length(file, option, schema, packet, offset, length, where)
        return self._unpadded(file, option, schema, packet, offset, length)

    def _inside(self, end: 'int') -> 'bool':
        """Whether an item ending ``end`` octets into the list lies within its container's Length.

        Args:
            end: Octets of the list up to where the item's Length ends.

        Returns:
            Whether ``end`` is inside the list, which, for the chunks of a packet,
            is what the data holds of them (:class:`ChunkListField`).

        .. versionadded:: 1.10.0

        """
        return end <= self._length

    def _read_cut(self, file: 'Any', option: 'Schema', schema: 'Type[Schema]',
                  packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str') -> 'Schema':
        """Take what the data holds of an item cut inside its padding, whose fields disagree with its Length.

        Args:
            file: Stream the item was read from, just past its fields, or where
                the data ends inside them.
            option: Item just unpacked, its fields read whole, or, where they
                run past its Length, as far as the data holds them.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the item begins at.
            length: Octets of the list left from there, which end inside the
                padding its Length gives it.

        Returns:
            ``option``, holding the octets left past its fields as its
            ``__remainder__``, so that its data keeps the octets read for a
            rebuild; or read with no padding where an engine frames it by its
            fields. It is framed and reported as it is with its padding present,
            the mismatch measured as :meth:`OptionField._read_by_length
            <pcapkit.corekit.fields.collections.OptionField._read_by_length>`
            measures it (:issue:`3341`), a last chunk as a parameter or cause
            (:issue:`3350`), the data ending inside its fields or not
            (:issue:`3369`).

        Raises:
            ProtocolError: Through
                :func:`~pcapkit.utilities.conformance.nonconforming`, on a
                construction or where :meth:`_mimic_length` refuses the item.

        Warns:
            ProtocolWarning: Through
                :func:`~pcapkit.utilities.conformance.nonconforming`, unless
                :meth:`_mimic_length` accepts it.

        .. versionadded:: 1.10.0

        """
        declared = cast('int', option['length'])
        padded = declared + pad_length(declared, 4)
        read = file.tell() - offset
        # NOTE: Fields read whole count off ``__length__`` no more than they read, so ``fields`` passes
        # ``read`` only where the data ends inside them, as in ``NestedOptionField._read_by_length`` (#3890).
        fields = max(read, self._fields_length(option, packet, length))
        mismatch = LengthMismatch(padded, fields, fields > read + self._data_after,
                                  self._length - length, length)
        mimic = self._mimic_length(option, mismatch)
        if mimic == 'fields':
            option.__dict__['__fields_framed__'] = True
            return self._unpadded(file, option, schema, packet, offset, length)

        # NOTE: The fields read take in the header, so the item is read on (#3259); the call
        # notes it, as ``NestedOptionField`` does for a construction to refuse.
        self._accepts_length_mismatch(option)
        option.__dict__['__remainder__'] = file.read(length - read)
        option.__dict__['__remainder_offset__'] = read
        nonconforming(self._disagrees(where, padded, fields), mimic=mimic)

        # NOTE: Data ending inside fields that run past the Length ends inside the padding that Length
        # gives, so the cut is the padding's, not a read past the data ``OptionField.unpack`` refuses (#3369).
        file.short = False
        return option

    def _disagrees(self, where: 'str', declared: 'int', fields: 'int') -> 'str':
        """Word the report of an item whose Length disagrees with its fields.

        Args:
            where: The item's code and offset.
            declared: Octets its Length declares, padded to four.
            fields: Octets its fields take, read or not.

        Returns:
            The message :meth:`OptionField._read_by_length
            <pcapkit.corekit.fields.collections.OptionField._read_by_length>`
            gives it where its padding is present (:issue:`3350`).

        .. versionadded:: 1.10.0

        """
        return (f'Field {self.name} has an option whose Length disagrees with its fields: {where} declares '
                f'{declared} octet(s), ' + (f'more than its fields take ({fields})' if declared > fields
                                            else 'fewer than its fields take'))

    @staticmethod
    def _unpadded(file: 'Any', option: 'Schema', schema: 'Type[Schema]',
                  packet: 'dict[str, Any]', offset: 'int', length: 'int') -> 'Schema':
        """Read an item an engine frames by its fields again, with no padding.

        Args:
            file: Stream the item was read from.
            option: Item just unpacked.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the item begins at.
            length: Octets of the area left from there.

        Returns:
            ``option``, read again with no padding where it is marked
            ``__fields_framed__`` and holds some, since the engine reads none
            after its fields, which the schema sizes by its Length
            (:issue:`3296`).

        .. versionadded:: 1.10.0

        """
        if option.__dict__.get('__fields_framed__') and option.__buffer__.get('padding'):
            file.seek(offset, io.SEEK_SET)
            option = schema.unpack(file, length, dict(packet, __padding__=0))  # type: ignore[call-arg,misc]
            option.__dict__['__fields_framed__'] = True
        return option


class NestedOptionField(PaddedOptionField):
    """Parameter or error cause list of a chunk, read within the chunk's ``length``.

    Args:
        *args: Arguments of :class:`PaddedOptionField`.
        base: Size of the chunk's fixed-length fields, including the four-octet
            chunk header.
        **kwargs: Keyword arguments of :class:`PaddedOptionField`.

    A chunk's parameters lie within its Chunk Length (:rfc:`9260#section-3.2.1`),
    which leaves out the chunk's padding (:rfc:`9260#section-3.2`). So each item
    begins and ends inside the parameter area, the chunk's ``length`` less
    ``base``, its own ``length`` covering at least its four-octet header and read
    whole with its padding; only the last item's padding may run on into the
    chunk's (:func:`nested_length`). A list that breaks this, has an item
    running past the data, or has one holding part of a fixed-width value
    (:func:`~pcapkit.corekit.schema.entries.whole_entries`, :issue:`3225`), is
    kept as the area itself, one
    :obj:`bytes` item, and the chunk's padding is left to its ``padding`` field
    (:func:`raw_padding_length`): a malformed item keeps its chunk's parameters
    raw rather than failing the packet (:issue:`3221`). An item whose Length
    disagrees with its fields is read on, as the list reads it, and refused on a
    construction rather than kept raw (:issue:`3259`), the capture cutting its
    padding or not (:issue:`3341`); one whose Length ends inside fields the data
    ends inside keeps the list raw, and is reported all the same (:issue:`3350`).

    .. versionadded:: 1.10.0

    """

    @property
    def base(self) -> 'int':
        """Size of the chunk's fixed-length fields, including its header."""
        return self._base

    def unpack(self, buffer: 'bytes | IO[bytes]',
               packet: 'dict[str, Any]') -> 'list[Parameter | ErrorCause | bytes]':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked items, or the parameter area as one :obj:`bytes` item where
            they do not lie within it.

        Raises:
            ProtocolError: On a construction, for an item whose Length disagrees
                with its fields, through
                :func:`~pcapkit.utilities.conformance.nonconforming`.

        Warns:
            ProtocolWarning: For an item whose Length ends inside fields the data
                ends inside, as :meth:`_read_by_length` measures it, once the
                list is kept raw, through
                :func:`~pcapkit.utilities.conformance.nonconforming`, unless
                :meth:`_mimic_length` accepts or, but on a construction, refuses
                it (:issue:`3350`).

        .. versionchanged:: 1.12.1

           A list kept hands its items' warnings to an enclosing
           :class:`~pcapkit.utilities.warnings.hold_warnings` block that holds,
           as :class:`~pcapkit.corekit.fields.collections.OptionField` hands on an
           option's, so a chunk refused after it drops them (:issue:`3895`).

        """
        if isinstance(buffer, bytes):
            data = buffer
        else:
            start = buffer.tell()
            data = buffer.read(max(self._length, 0))
            buffer.seek(start, io.SEEK_SET)

        area = self._area = max((packet.get('length') or 0) - self._base, 0)
        self._mismatched = False
        self._overrun = None  # type: Optional[tuple[str, LengthMimic]]
        with hold_warnings(hand_on=True) as trial:
            try:
                # NOTE: An item past the data, or holding part of a value, keeps the area raw
                # below, so its error is quiet.
                with CaughtByCaller(ProtocolError):
                    items = super().unpack(data, packet)  # type: Optional[list[Schema]]
            except ProtocolError:
                # NOTE: A construction is refused an item its Length disagrees with (#3259).
                if self._mismatched and constructing.get() == 'fields':
                    raise
                items = None
            # NOTE: A list kept raw drops the warnings of its trial parse, as #1580 drops a layer's.
            trial.discard = items is None or not self._within(items, area, len(data))
        if not trial.discard:
            return cast('list[Parameter | ErrorCause | bytes]', items)

        self._option_padding = max(self._length - area, 0)
        overrun = cast('Optional[tuple[str, LengthMimic]]', self._overrun)
        if overrun is None:
            return [data[:area]]

        # NOTE: An engine refusing the item keeps the list raw quietly, as its trial does, but on a construction.
        message, mimic = overrun
        if mimic is None or (mimic == 'refuse' and constructing.get() == 'fields'):
            nonconforming(message, mimic=mimic)
            return [_ReportedArea(data[:area])]
        return [data[:area]]

    def __init__(self, *args: 'Any', base: 'int', **kwargs: 'Any') -> 'None':
        super().__init__(*args, **kwargs)
        self._base = base
        self._area = 0
        self._mismatched = False
        self._overrun = None

    def _read_by_length(self, file: 'Any', option: 'Schema', schema: 'Type[Schema]',
                        packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str') -> 'Schema':
        """Take the octets an item's Length declares, and what the data holds of its padding.

        Args:
            file: Stream the item was read from, just past its fields.
            option: Item just unpacked.
            schema: Schema it was unpacked with.
            packet: Packet data.
            offset: Stream position the item begins at.
            length: Octets of the area left from there.
            where: The item's code and offset, for a message.

        Returns:
            As :meth:`PaddedOptionField._read_by_length` returns, but that an item
            whose Length, within the chunk's ``length`` and covering its header,
            ends inside fields the data ends inside, before the end of the
            padding that Length gives it, is the cut's, which keeps the list
            raw. The Length alone breaks :rfc:`9260#section-3.2.1`, so the
            mismatch is measured as :meth:`OptionField._read_by_length
            <pcapkit.corekit.fields.collections.OptionField._read_by_length>`
            measures it with the padding present, and :meth:`unpack` reports it
            once the list is kept raw (:issue:`3350`).

        Raises:
            ProtocolError: As :meth:`PaddedOptionField._read_by_length` refuses a
                Length disagreeing with the fields.

        Warns:
            ProtocolWarning: As :meth:`PaddedOptionField._read_by_length` reports
                a Length disagreeing with the fields.

        .. versionadded:: 1.10.0

        """
        record = cut_at(option)
        declared = cast('int', option['length'])
        padded = declared + pad_length(declared, 4)
        start = self._length - length
        read = file.tell() - offset
        if record is None or record.field == 'padding' or declared < 4 or start + declared > self._area \
                or read >= padded:
            return super()._read_by_length(file, option, schema, packet, offset, length, where)

        # NOTE: The data holds the area, so it ends inside fields running past the Length, before the
        # padding ends; with the padding there, ``OptionField`` reads the item within its Length (#3350).
        fields = max(read, self._fields_length(option, packet, length))
        mismatch = LengthMismatch(padded, fields, fields > read + self._data_after, start, length)
        self._overrun = (self._disagrees(where, padded, fields), self._mimic_length(option, mismatch))
        return option

    def _inside(self, end: 'int') -> 'bool':
        """Whether an item ending ``end`` octets into the list lies within the chunk's ``length``.

        Args:
            end: Octets of the list up to where the item's Length ends.

        Returns:
            Whether ``end`` is inside the parameter area, the chunk's ``length``
            less :attr:`base`, which leaves the chunk's padding out
            (:rfc:`9260#section-3.2`).

        .. versionadded:: 1.10.0

        """
        return end <= self._area

    def _mimic_length(self, option: 'Schema', mismatch: 'LengthMismatch') -> 'LengthMimic':
        """Ask ``length_mimic`` of an item, counting the octets left within the chunk's ``length``.

        Args:
            option: Item just unpacked.
            mismatch: How its Length disagrees with its fields.

        Returns:
            As :meth:`OptionField._mimic_length
            <pcapkit.corekit.fields.collections.OptionField._mimic_length>`
            returns, but that ``mismatch.left`` leaves out the chunk's padding,
            as each engine reads the items within the chunk's ``length``:
            Wireshark hands the last one what is left of it (:issue:`3296`).

        .. versionadded:: 1.10.0

        """
        left = min(mismatch.left, max(self._area - mismatch.offset, 0))
        return super()._mimic_length(option, mismatch._replace(left=left))

    def _accepts_length_mismatch(self, option: 'Schema') -> 'bool':  # pylint: disable=unused-argument
        """Whether an item whose Length disagrees with its fields is read on.

        Args:
            option: Item just unpacked.

        Returns:
            :data:`True`, as for any list, noting the item so that
            :meth:`unpack` raises the refusal a construction meets rather than
            keep the area raw (:issue:`3259`); :data:`False` for one whose
            ``length`` is below its four-octet header, which delimits nothing
            (:rfc:`9260#section-3.2`), so the area is kept raw, unless an engine
            frames the item by its fields (:issue:`3296`).

        .. versionadded:: 1.10.0

        """
        if cast('int', option['length']) < 4:
            return False
        self._mismatched = True
        return True

    @staticmethod
    def _within(items: 'list[Schema]', area: 'int', present: 'int') -> 'bool':
        """Whether ``items`` lie within the parameter area.

        Args:
            items: Items unpacked from the list's octets.
            area: Octets of the parameter area.
            present: Octets of the list present.

        Returns:
            Whether each item begins and ends inside ``area``, its ``length`` at
            least four, and takes that ``length`` padded to four octets, or what
            is left of the octets present, the surplus past its fields included
            (:issue:`3259`); or, where an engine framed it by its fields, takes
            them inside ``area`` (:issue:`3296`).

        """
        offset = 0
        for item in items:
            length = cast('int', item.__dict__['length'])
            taken = sum(map(len, item.__buffer__.values())) + len(item.__dict__.get('__remainder__', b''))
            # NOTE: An item an engine framed by its fields takes them, not its Length (#3296).
            if item.__dict__.get('__fields_framed__'):
                if offset + taken > area:
                    return False
            elif length < 4 or offset + length > area or taken != min(length + pad_length(length, 4),
                                                                        present - offset):
                return False
            offset += taken
        return True


def raw_padding_length(name: 'str', *, base: 'int') -> 'Callable[[dict[str, Any]], int]':
    """Build the length callback of the ``padding`` field after a chunk's nested list.

    Args:
        name: Name of the chunk's parameter or error cause list.
        base: Size of the chunk's fixed-length fields, including the four-octet
            chunk header.

    Returns:
        A callback returning zero where that list holds a nested schema a
        rebuild writes as one, since its last item then carries the chunk's
        padding. Otherwise, as for one :class:`NestedOptionField` keeps raw, it
        returns :func:`padding_length`, less the octets the list holds past the
        chunk's ``length``: a list rebuilt from the octets each item's Length
        declared (:issue:`3259`) ends with its last item's padding, which that
        ``length`` leaves out (:rfc:`9260#section-3.2`), so the chunk takes no
        more (:issue:`3334`). A parsed item counts as the octets
        :func:`~pcapkit.corekit.schema.declared_length.declared_octets` gives
        it, as its rebuild writes them, so a list a capture cut inside its
        last item's padding leaves the chunk's padding cut too (:issue:`3341`).

    .. versionadded:: 1.10.0

    """
    def callback(pkt: 'dict[str, Any]') -> 'int':
        items = pkt.get(name) or ()
        if isinstance(items, (bytes, bytearray)):
            items = (items,)
        octets = 0
        for item in items:
            if isinstance(item, Schema):
                item = declared_octets(item, padded_length)
                if item is None:
                    return 0
            octets += len(item)
        surplus = octets - max((pkt.get('length') or 0) - base, 0)
        return max(padding_length(pkt) - max(surplus, 0), 0)
    return callback


def keep_raw(chunk: 'Schema', name: 'str') -> 'bytes':
    """Keep a chunk's parsed parameter or error cause list raw.

    Args:
        chunk: Parsed chunk schema.
        name: Name of its :class:`NestedOptionField`.

    Returns:
        The octets of the parameter area, for a list whose items lie within the
        area but whose reader refuses one (:issue:`3221`). ``chunk`` is left
        holding them as its list and the octets after them as its ``padding``,
        a cut recorded there, as for a list :class:`NestedOptionField` keeps raw.

    .. versionadded:: 1.10.0

    """
    field = cast('NestedOptionField', chunk.__fields__[name])
    octets = b''.join(bytes(item) + item.__dict__.get('__remainder__', b'') for item in chunk.__dict__[name])
    area = max(cast('int', chunk.__dict__['length']) - field.base, 0)
    padding = octets[area:]

    chunk.__dict__[name] = [octets[:area]]
    chunk.__dict__['padding'] = padding
    if len(padding) < padding_length(chunk.__dict__):
        record_cut(chunk, 'padding', len(padding), replace=True)
    return octets[:area]


class _ReportedArea(bytes):
    """Parameter area :class:`NestedOptionField` kept raw, having reported an
    item whose Length ends inside fields the data ends inside (:issue:`3350`)."""


def reported_octets(chunk: 'Schema') -> 'Optional[bytes]':
    """Return the octets of a chunk whose list was kept raw around an item it reported.

    Args:
        chunk: Parsed chunk, parameter or error cause schema.

    Returns:
        The octets ``chunk`` read, where :class:`NestedOptionField` kept its
        list raw having reported an item whose Length ends inside fields the
        data ends inside; :data:`None` otherwise. Its data keeps them as its
        ``__declared__``, which its rebuild writes and reads again, so that it
        reports the item as its parse did (:issue:`3350`).

    .. versionadded:: 1.10.0

    """
    for name, field in chunk.__fields__.items():
        items = chunk.__dict__.get(name)
        if isinstance(field, NestedOptionField) and isinstance(items, list) \
                and any(isinstance(item, _ReportedArea) for item in items):
            return bytes(chunk)
    return None


class ErrorCause(EnumSchema[Enum_CauseCode]):
    """Header schema for SCTP error causes."""

    __default__ = lambda: UnknownCause

    #: Cause code.
    code: 'Enum_CauseCode' = EnumField(length=2, namespace=Enum_CauseCode)
    #: Cause length.
    length: 'int' = UInt16Field()

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process; see :func:`pre_pack_padding`."""
        pre_pack_padding(self, packet)


@schema_final
class UnknownCause(ErrorCause):
    """Header schema for SCTP error causes with unknown cause codes."""

    #: Cause-specific information.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class InvalidStreamIdentifierCause(ErrorCause, code=Enum_CauseCode.Invalid_Stream_Identifier):
    """Header schema for SCTP invalid stream identifier error cause."""

    #: Stream identifier of the offending DATA chunk.
    stream_id: 'int' = UInt16Field()
    #: Reserved.
    reserved: 'bytes' = BytesField(length=2)
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', stream_id: 'int',
                     reserved: 'bytes') -> 'None': ...


@schema_final
class MissingMandatoryParameterCause(ErrorCause, code=Enum_CauseCode.Missing_Mandatory_Parameter):
    """Header schema for SCTP missing mandatory parameter error cause."""

    #: Number of missing parameters.
    num: 'int' = UInt32Field()
    #: Missing parameter types; see :func:`~pcapkit.corekit.schema.entries.whole_entries`.
    types: 'list[Enum_Parameter]' = ListField(
        length=whole_entries(bounded(
            lambda pkt: min(max(pkt['num'], 0) * 2, max(pkt['length'] - 8, 0))), 2,
            'SCTP: [Cause {code}] invalid length: {length}'),
        item_type=EnumField(length=2, namespace=Enum_Parameter),
    )
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', num: 'int',
                     types: 'list[Enum_Parameter]') -> 'None': ...


@schema_final
class StaleCookieCause(ErrorCause, code=Enum_CauseCode.Stale_Cookie):
    """Header schema for SCTP stale cookie error cause."""

    #: Measure of staleness, in microseconds.
    staleness: 'int' = UInt32Field()
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', staleness: 'int') -> 'None': ...


@schema_final
class OutOfResourceCause(ErrorCause, code=Enum_CauseCode.Out_of_Resource):
    """Header schema for SCTP out of resource error cause."""

    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int') -> 'None': ...


@schema_final
class UnresolvableAddressCause(ErrorCause, code=Enum_CauseCode.Unresolvable_Address):
    """Header schema for SCTP unresolvable address error cause."""

    #: The offending address parameter, complete with its type and length.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class UnrecognizedChunkTypeCause(ErrorCause, code=Enum_CauseCode.Unrecognized_Chunk_Type):
    """Header schema for SCTP unrecognized chunk type error cause."""

    #: The unrecognized chunk, complete with its type, flags and length.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class InvalidMandatoryParameterCause(ErrorCause, code=Enum_CauseCode.Invalid_Mandatory_Parameter):
    """Header schema for SCTP invalid mandatory parameter error cause."""

    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int') -> 'None': ...


@schema_final
class UnrecognizedParametersCause(ErrorCause, code=Enum_CauseCode.Unrecognized_Parameters):
    """Header schema for SCTP unrecognized parameters error cause."""

    #: The unrecognized parameters, complete with their types and lengths.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class NoUserDataCause(ErrorCause, code=Enum_CauseCode.No_User_Data):
    """Header schema for SCTP no user data error cause."""

    #: TSN of the offending DATA chunk.
    tsn: 'int' = UInt32Field()
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', tsn: 'int') -> 'None': ...


@schema_final
class CookieReceivedWhileShuttingDownCause(ErrorCause, code=Enum_CauseCode.Cookie_Received_While_Shutting_Down):  # pylint: disable=line-too-long
    """Header schema for SCTP cookie received while shutting down error cause."""

    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int') -> 'None': ...


@schema_final
class RestartOfAnAssociationWithNewAddressesCause(ErrorCause, code=Enum_CauseCode.Restart_of_an_Association_with_New_Addresses):  # pylint: disable=line-too-long
    """Header schema for SCTP restart of an association with new addresses error cause."""

    #: The new address parameters, complete with their types and lengths.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class UserInitiatedAbortCause(ErrorCause, code=Enum_CauseCode.User_Initiated_Abort):
    """Header schema for SCTP user-initiated abort error cause."""

    #: Upper layer abort reason.
    info: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', info: 'bytes') -> 'None': ...


@schema_final
class ProtocolViolationCause(ErrorCause, code=Enum_CauseCode.Protocol_Violation):
    """Header schema for SCTP protocol violation error cause."""

    #: Additional information.
    info: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_CauseCode', length: 'int', info: 'bytes') -> 'None': ...


class Parameter(EnumSchema[Enum_Parameter]):
    """Header schema for SCTP chunk parameters."""

    __default__ = lambda: UnknownParameter

    #: Parameter type.
    type: 'Enum_Parameter' = EnumField(length=2, namespace=Enum_Parameter)
    #: Parameter length.
    length: 'int' = UInt16Field()

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process; see :func:`pre_pack_padding`."""
        pre_pack_padding(self, packet)


@schema_final
class UnknownParameter(Parameter):
    """Header schema for SCTP chunk parameters with unknown types."""

    #: Parameter value.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class HeartbeatInfoParameter(Parameter, code=Enum_Parameter.Heartbeat_Info):
    """Header schema for SCTP heartbeat info parameter."""

    #: Sender-specific heartbeat info.
    info: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', info: 'bytes') -> 'None': ...


@schema_final
class IPv4AddressParameter(Parameter, code=Enum_Parameter.IPv4_Address):
    """Header schema for SCTP IPv4 address parameter."""

    #: IPv4 address of the sending endpoint.
    address: 'IPv4Address' = IPv4AddressField()
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int',
                     address: 'IPv4Address | int | str | bytes') -> 'None': ...


@schema_final
class IPv6AddressParameter(Parameter, code=Enum_Parameter.IPv6_Address):
    """Header schema for SCTP IPv6 address parameter."""

    #: IPv6 address of the sending endpoint.
    address: 'IPv6Address' = IPv6AddressField()
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int',
                     address: 'IPv6Address | int | str | bytes') -> 'None': ...


@schema_final
class StateCookieParameter(Parameter, code=Enum_Parameter.State_Cookie):
    """Header schema for SCTP state cookie parameter."""

    #: State cookie.
    cookie: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', cookie: 'bytes') -> 'None': ...


@schema_final
class UnrecognizedParameter(Parameter, code=Enum_Parameter.Unrecognized_Parameter):
    """Header schema for SCTP unrecognized parameter parameter."""

    #: The unrecognized parameter, complete with its type and length.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', value: 'bytes') -> 'None': ...


@schema_final
class CookiePreservativeParameter(Parameter, code=Enum_Parameter.Cookie_Preservative):
    """Header schema for SCTP cookie preservative parameter."""

    #: Suggested cookie life-span increment, in milliseconds.
    increment: 'int' = UInt32Field()
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', increment: 'int') -> 'None': ...


@schema_final
class HostNameAddressParameter(Parameter, code=Enum_Parameter.Host_Name_Address):
    """Header schema for SCTP host name address parameter."""

    #: Host name as captured. :rfc:`9260#section-3.3.2.1.4` asks for at least one
    #: null terminator, but a parsed name may lack it.
    name: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', name: 'bytes') -> 'None': ...


@schema_final
class SupportedAddressTypesParameter(Parameter, code=Enum_Parameter.Supported_Address_Types):
    """Header schema for SCTP supported address types parameter."""

    #: Supported address types, given as address parameter types; see
    #: :func:`~pcapkit.corekit.schema.entries.whole_entries`.
    types: 'list[Enum_Parameter]' = ListField(
        length=whole_entries(bounded(lambda pkt: max(pkt['length'] - 4, 0)), 2,
                             'SCTP: [Param {type}] invalid length: {length}'),
        item_type=EnumField(length=2, namespace=Enum_Parameter),
    )
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int',
                     types: 'list[Enum_Parameter]') -> 'None': ...


@schema_final
class PaddingParameter(Parameter, code=Enum_Parameter.Padding):
    """Header schema for SCTP padding parameter.

    .. versionadded:: 1.7.0

    """

    #: Padding data, which the receiver ignores.
    data: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class SupportedExtensionsParameter(Parameter, code=Enum_Parameter.Supported_Extensions):
    """Header schema for SCTP supported extensions parameter.

    .. versionadded:: 1.7.0

    """

    #: Chunk types of the extensions the sender supports.
    types: 'list[Enum_Chunk]' = ListField(
        length=bounded(lambda pkt: max(pkt['length'] - 4, 0)),
        item_type=EnumField(length=1, namespace=Enum_Chunk),
    )
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int',
                     types: 'list[Enum_Chunk]') -> 'None': ...


@schema_final
class ForwardTSNSupportedParameter(Parameter, code=Enum_Parameter.Forward_TSN_supported):
    """Header schema for SCTP Forward-TSN-Supported parameter.

    .. versionadded:: 1.7.0

    """

    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Parameter', length: 'int') -> 'None': ...


@schema_final
class GapAckBlock(Schema):
    """Header schema for SCTP SACK chunk gap ack blocks."""

    #: Start offset TSN of the gap ack block.
    start: 'int' = UInt16Field()
    #: End offset TSN of the gap ack block.
    end: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, start: 'int', end: 'int') -> 'None': ...


@schema_final
class ForwardTSNStream(Schema):
    """Header schema for SCTP FORWARD TSN chunk stream entries.

    .. versionadded:: 1.7.0

    """

    #: Stream identifier of the skipped stream.
    stream_id: 'int' = UInt16Field()
    #: Largest stream sequence number skipped in the stream.
    stream_seq: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, stream_id: 'int', stream_seq: 'int') -> 'None': ...


@schema_final
class IForwardTSNStream(Schema):
    """Header schema for SCTP I-FORWARD-TSN chunk stream entries.

    .. versionadded:: 1.7.0

    """

    #: Stream identifier of the skipped stream.
    stream_id: 'int' = UInt16Field()
    #: Entry flags.
    flags: 'IForwardTSNStreamFlags' = BitField(length=2, namespace={
        'reserved': (0, 15),
        'U': (15, 1),
    })
    #: Largest message identifier skipped in the stream.
    mid: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, stream_id: 'int', flags: 'IForwardTSNStreamFlags',
                     mid: 'int') -> 'None': ...


class Chunk(EnumSchema[Enum_Chunk]):
    """Header schema for SCTP chunks."""

    __default__ = lambda: UnknownChunk

    #: Chunk type.
    type: 'Enum_Chunk' = EnumField(length=1, namespace=Enum_Chunk)
    #: Chunk flags, whose meaning depends on the chunk type.
    flags: 'bytes' = BytesField(length=1)
    #: Chunk length, excluding any trailing padding.
    length: 'int' = UInt16Field()

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: Packet data.

        A chunk :class:`ChunkListField` reads, which it marks as
        ``__whole_chunks__``, is given the rest of its run of whole chunks, which
        ends where the data does, so it is read as ending there, through
        :func:`~pcapkit.corekit.schema.short_read.carry_cut`: fields running
        past it are the cut its short read records, not an overrun that warns.
        So is a last chunk cut inside its padding (:issue:`3369`), and one
        whose fields run past its Length, its padding present, which its Length
        then frames (:issue:`3384`).

        .. versionadded:: 1.10.0

        """
        if packet.get('__whole_chunks__'):
            carry_cut(packet)

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process; see :func:`pre_pack_padding`."""
        pre_pack_padding(self, packet)


@schema_final
class UnknownChunk(Chunk):
    """Header schema for SCTP chunks with unknown types."""

    #: Chunk value.
    value: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     value: 'bytes') -> 'None': ...


@schema_final
class DATAChunk(Chunk, code=Enum_Chunk.Payload_Data):
    """Header schema for SCTP DATA chunks."""

    #: Chunk flags.
    flags: 'DATAChunkFlags' = BitField(length=1, namespace={
        'reserved': (0, 4),
        'I': (4, 1),
        'U': (5, 1),
        'B': (6, 1),
        'E': (7, 1),
    })
    #: Transmission sequence number.
    tsn: 'int' = UInt32Field()
    #: Stream identifier.
    stream_id: 'int' = UInt16Field()
    #: Stream sequence number.
    stream_seq: 'int' = UInt16Field()
    #: Payload protocol identifier.
    ppid: 'Enum_PayloadProtocolIdentifier' = EnumField(
        length=4, namespace=Enum_PayloadProtocolIdentifier)
    #: User data.
    data: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 16, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'DATAChunkFlags', length: 'int', tsn: 'int',
                     stream_id: 'int', stream_seq: 'int',
                     ppid: 'Enum_PayloadProtocolIdentifier | int', data: 'bytes') -> 'None': ...


@schema_final
class INITChunk(Chunk, code=Enum_Chunk.Initiation):
    """Header schema for SCTP INIT chunks."""

    #: Initiate tag.
    init_tag: 'int' = UInt32Field()
    #: Advertised receiver window credit.
    a_rwnd: 'int' = UInt32Field()
    #: Number of outbound streams.
    outbound_streams: 'int' = UInt16Field()
    #: Number of inbound streams.
    inbound_streams: 'int' = UInt16Field()
    #: Initial transmission sequence number.
    init_tsn: 'int' = UInt32Field()
    #: Optional and variable-length parameters, including the chunk's own
    #: trailing padding, or the parameter area kept raw; see
    #: :class:`NestedOptionField`.
    parameters: 'list[Parameter | bytes]' = NestedOptionField(
        length=bounded(nested_length(20)),
        base=20,
        base_schema=Parameter,
        type_name='type',
        registry=Parameter.registry,
        option_length=padded_length,
        length_mimic=parameter_length_mimic,
    )
    #: Padding, where :attr:`parameters` holds octets alone; see :func:`raw_padding_length`.
    padding: 'bytes' = PaddingField(length=raw_padding_length('parameters', base=20))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int', init_tag: 'int',
                     a_rwnd: 'int', outbound_streams: 'int', inbound_streams: 'int',
                     init_tsn: 'int',
                     parameters: 'list[Parameter | bytes] | bytes') -> 'None': ...


@schema_final
class INITACKChunk(Chunk, code=Enum_Chunk.Initiation_Acknowledgement):
    """Header schema for SCTP INIT ACK chunks."""

    #: Initiate tag.
    init_tag: 'int' = UInt32Field()
    #: Advertised receiver window credit.
    a_rwnd: 'int' = UInt32Field()
    #: Number of outbound streams.
    outbound_streams: 'int' = UInt16Field()
    #: Number of inbound streams.
    inbound_streams: 'int' = UInt16Field()
    #: Initial transmission sequence number.
    init_tsn: 'int' = UInt32Field()
    #: Optional and variable-length parameters, including the chunk's own
    #: trailing padding, or the parameter area kept raw; see
    #: :class:`NestedOptionField`.
    parameters: 'list[Parameter | bytes]' = NestedOptionField(
        length=bounded(nested_length(20)),
        base=20,
        base_schema=Parameter,
        type_name='type',
        registry=Parameter.registry,
        option_length=padded_length,
        length_mimic=parameter_length_mimic,
    )
    #: Padding, where :attr:`parameters` holds octets alone; see :func:`raw_padding_length`.
    padding: 'bytes' = PaddingField(length=raw_padding_length('parameters', base=20))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int', init_tag: 'int',
                     a_rwnd: 'int', outbound_streams: 'int', inbound_streams: 'int',
                     init_tsn: 'int',
                     parameters: 'list[Parameter | bytes] | bytes') -> 'None': ...


@schema_final
class SACKChunk(Chunk, code=Enum_Chunk.Selective_Acknowledgement):
    """Header schema for SCTP SACK chunks."""

    #: Cumulative TSN ack.
    cum_tsn_ack: 'int' = UInt32Field()
    #: Advertised receiver window credit.
    a_rwnd: 'int' = UInt32Field()
    #: Number of gap ack blocks.
    num_gap_blocks: 'int' = UInt16Field()
    #: Number of duplicate TSNs.
    num_dup_tsn: 'int' = UInt16Field()
    #: Gap ack blocks.
    gap_blocks: 'list[GapAckBlock]' = ListField(
        length=bounded(
            lambda pkt: min(max(pkt['num_gap_blocks'], 0) * 4, max(pkt['length'] - 16, 0))),
        item_type=SchemaField(length=4, schema=GapAckBlock),
    )
    #: Duplicate TSNs; see :func:`~pcapkit.corekit.schema.entries.whole_entries`.
    dup_tsn: 'list[int]' = ListField(
        length=whole_entries(bounded(
            lambda pkt: min(max(pkt['num_dup_tsn'], 0) * 4,
                            max(pkt['length'] - 16 - max(pkt['num_gap_blocks'], 0) * 4, 0))),
            4, 'SCTP: [Chunk {type}] invalid length: {length}'),
        item_type=UInt32Field(),
    )
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int', cum_tsn_ack: 'int',
                     a_rwnd: 'int', num_gap_blocks: 'int', num_dup_tsn: 'int',
                     gap_blocks: 'list[GapAckBlock] | bytes',
                     dup_tsn: 'list[int] | bytes') -> 'None': ...


@schema_final
class HeartbeatChunk(Chunk, code=Enum_Chunk.Heartbeat_Request):
    """Header schema for SCTP HEARTBEAT chunks."""

    #: Heartbeat information parameters, including the chunk's own trailing
    #: padding, or the parameter area kept raw; see :class:`NestedOptionField`.
    parameters: 'list[Parameter | bytes]' = NestedOptionField(
        length=bounded(nested_length(4)),
        base=4,
        base_schema=Parameter,
        type_name='type',
        registry=Parameter.registry,
        option_length=padded_length,
        length_mimic=heartbeat_parameter_length_mimic,
    )
    #: Padding, where :attr:`parameters` holds octets alone; see :func:`raw_padding_length`.
    padding: 'bytes' = PaddingField(length=raw_padding_length('parameters', base=4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     parameters: 'list[Parameter | bytes] | bytes') -> 'None': ...


@schema_final
class HeartbeatACKChunk(Chunk, code=Enum_Chunk.Heartbeat_Acknowledgement):
    """Header schema for SCTP HEARTBEAT ACK chunks."""

    #: Heartbeat information parameters, including the chunk's own trailing
    #: padding, or the parameter area kept raw; see :class:`NestedOptionField`.
    parameters: 'list[Parameter | bytes]' = NestedOptionField(
        length=bounded(nested_length(4)),
        base=4,
        base_schema=Parameter,
        type_name='type',
        registry=Parameter.registry,
        option_length=padded_length,
        length_mimic=heartbeat_parameter_length_mimic,
    )
    #: Padding, where :attr:`parameters` holds octets alone; see :func:`raw_padding_length`.
    padding: 'bytes' = PaddingField(length=raw_padding_length('parameters', base=4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     parameters: 'list[Parameter | bytes] | bytes') -> 'None': ...


@schema_final
class AbortChunk(Chunk, code=Enum_Chunk.Abort):
    """Header schema for SCTP ABORT chunks."""

    #: Chunk flags.
    flags: 'TBitFlags' = BitField(length=1, namespace={
        'reserved': (0, 7),
        'T': (7, 1),
    })
    #: Zero or more error causes, including the chunk's own trailing padding,
    #: or the cause area kept raw; see :class:`NestedOptionField`.
    error: 'list[ErrorCause | bytes]' = NestedOptionField(
        length=bounded(nested_length(4)),
        base=4,
        base_schema=ErrorCause,
        type_name='code',
        registry=ErrorCause.registry,
        option_length=padded_length,
        length_mimic=cause_length_mimic,
    )
    #: Padding, where :attr:`error` holds octets alone; see :func:`raw_padding_length`.
    padding: 'bytes' = PaddingField(length=raw_padding_length('error', base=4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'TBitFlags', length: 'int',
                     error: 'list[ErrorCause | bytes] | bytes') -> 'None': ...


@schema_final
class ShutdownChunk(Chunk, code=Enum_Chunk.Shutdown):
    """Header schema for SCTP SHUTDOWN chunks."""

    #: Cumulative TSN ack.
    cum_tsn_ack: 'int' = UInt32Field()
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     cum_tsn_ack: 'int') -> 'None': ...


@schema_final
class ShutdownACKChunk(Chunk, code=Enum_Chunk.Shutdown_Acknowledgement):
    """Header schema for SCTP SHUTDOWN ACK chunks."""

    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int') -> 'None': ...


@schema_final
class ErrorChunk(Chunk, code=Enum_Chunk.Operation_Error):
    """Header schema for SCTP ERROR chunks."""

    #: One or more error causes, including the chunk's own trailing padding,
    #: or the cause area kept raw; see :class:`NestedOptionField`.
    error: 'list[ErrorCause | bytes]' = NestedOptionField(
        length=bounded(nested_length(4)),
        base=4,
        base_schema=ErrorCause,
        type_name='code',
        registry=ErrorCause.registry,
        option_length=padded_length,
        length_mimic=cause_length_mimic,
    )
    #: Padding, where :attr:`error` holds octets alone; see :func:`raw_padding_length`.
    padding: 'bytes' = PaddingField(length=raw_padding_length('error', base=4))

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     error: 'list[ErrorCause | bytes] | bytes') -> 'None': ...


@schema_final
class CookieEchoChunk(Chunk, code=Enum_Chunk.State_Cookie):
    """Header schema for SCTP COOKIE ECHO chunks."""

    #: State cookie, as received in the INIT ACK chunk's state cookie parameter.
    cookie: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     cookie: 'bytes') -> 'None': ...


@schema_final
class CookieACKChunk(Chunk, code=Enum_Chunk.Cookie_Acknowledgement):
    """Header schema for SCTP COOKIE ACK chunks."""

    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int') -> 'None': ...


@schema_final
class ShutdownCompleteChunk(Chunk, code=Enum_Chunk.Shutdown_Complete):
    """Header schema for SCTP SHUTDOWN COMPLETE chunks."""

    #: Chunk flags.
    flags: 'TBitFlags' = BitField(length=1, namespace={
        'reserved': (0, 7),
        'T': (7, 1),
    })
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'TBitFlags', length: 'int') -> 'None': ...


@schema_final
class IDATAChunk(Chunk, code=Enum_Chunk.Payload_Data_supporting_Interleaving):
    """Header schema for SCTP I-DATA chunks.

    .. versionadded:: 1.7.0

    """

    #: Chunk flags.
    flags: 'DATAChunkFlags' = BitField(length=1, namespace={
        'reserved': (0, 4),
        'I': (4, 1),
        'U': (5, 1),
        'B': (6, 1),
        'E': (7, 1),
    })
    #: Transmission sequence number.
    tsn: 'int' = UInt32Field()
    #: Stream identifier.
    stream_id: 'int' = UInt16Field()
    #: Reserved.
    reserved: 'int' = UInt16Field()
    #: Message identifier.
    mid: 'int' = UInt32Field()
    #: Payload protocol identifier, which the field holds on the first
    #: fragment of a user message, with the ``B`` bit set.
    ppid: 'Optional[Enum_PayloadProtocolIdentifier]' = ConditionalField(
        EnumField(length=4, namespace=Enum_PayloadProtocolIdentifier),
        lambda pkt: bool(pkt['flags']['B']),
    )
    #: Fragment sequence number, which the field holds on every later fragment.
    fsn: 'Optional[int]' = ConditionalField(UInt32Field(), lambda pkt: not pkt['flags']['B'])
    #: User data.
    data: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 20, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'DATAChunkFlags', length: 'int', tsn: 'int',
                     stream_id: 'int', reserved: 'int', mid: 'int',
                     ppid: 'Optional[Enum_PayloadProtocolIdentifier | int]',
                     fsn: 'Optional[int]', data: 'bytes') -> 'None': ...


@schema_final
class PaddingChunk(Chunk, code=Enum_Chunk.Padding_Chunk):
    """Header schema for SCTP PAD chunks.

    .. versionadded:: 1.7.0

    """

    #: Padding data, which the receiver ignores.
    data: 'bytes' = BytesField(length=lambda pkt: max(pkt['length'] - 4, 0))
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int',
                     data: 'bytes') -> 'None': ...


@schema_final
class ForwardTSNChunk(Chunk, code=Enum_Chunk.Forward_TSN):
    """Header schema for SCTP FORWARD TSN chunks.

    .. versionadded:: 1.7.0

    """

    #: New cumulative TSN.
    new_cum_tsn: 'int' = UInt32Field()
    #: Skipped streams.
    streams: 'list[ForwardTSNStream]' = ListField(
        length=bounded(entries_length(8, 4)),
        item_type=SchemaField(length=4, schema=ForwardTSNStream),
    )
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int', new_cum_tsn: 'int',
                     streams: 'list[ForwardTSNStream] | bytes') -> 'None': ...


@schema_final
class IForwardTSNChunk(Chunk, code=Enum_Chunk.I_FORWARD_TSN):
    """Header schema for SCTP I-FORWARD-TSN chunks.

    .. versionadded:: 1.7.0

    """

    #: New cumulative TSN.
    new_cum_tsn: 'int' = UInt32Field()
    #: Skipped streams.
    streams: 'list[IForwardTSNStream]' = ListField(
        length=bounded(entries_length(8, 8)),
        item_type=SchemaField(length=8, schema=IForwardTSNStream),
    )
    #: Padding.
    padding: 'bytes' = PaddingField(length=padding_length)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Chunk', flags: 'bytes', length: 'int', new_cum_tsn: 'int',
                     streams: 'list[IForwardTSNStream] | bytes') -> 'None': ...


def whole_chunks_length(data: 'bytes') -> 'int':
    """Length of the run of whole chunks at the front of ``data``.

    Args:
        data: Chunk area of an SCTP packet.

    Returns:
        Number of octets up to the end of the last chunk whose declared
        ``length`` octets are all present, with as much of its padding as there
        is, see :class:`PaddedOptionField`. A ``length`` below the four-octet chunk
        header (:rfc:`9260#section-3.2`) delimits nothing, so the run stops
        there too; four zero octets would otherwise read as a DATA chunk.

    """
    end, size = 0, len(data)
    while size - end >= 4:
        length = int.from_bytes(data[end + 2:end + 4], 'big')
        stop = end + length
        if length < 4 or stop > size:
            break
        end = min(stop + pad_length(length, 4), size)
    return end


class ChunkListField(PaddedOptionField):
    """Chunk list that stops at the last whole chunk.

    SCTP has no packet length field, so octets after the last whole chunk --
    fewer than a chunk header, or a chunk whose ``length`` runs past the data --
    cannot be told apart from a chunk cut short. They are not parsed but
    reported as option padding, which :meth:`Schema.unpack
    <pcapkit.protocols.schema.Schema.unpack>` hands back to the stream for
    :attr:`SCTP.trailer` to keep as captured (:issue:`1468`). The padding is the
    rest of the area declared, as for any
    :class:`~pcapkit.corekit.fields.collections.OptionField`, so an area the data
    ends inside hands back only the octets present (:issue:`2685`). The last
    whole chunk may be cut inside its padding, and is kept as
    :class:`PaddedOptionField` keeps one (:issue:`2680`). Each chunk is read as
    ending where the data does, as the rest of the run it is given does
    (:meth:`Chunk.pre_unpack`, :issue:`3369`, :issue:`3384`).

    """

    def unpack(self, buffer: 'bytes | IO[bytes]', packet: 'dict[str, Any]') -> 'list[Chunk]':
        """Unpack field value from :obj:`bytes`.

        Args:
            buffer: Field buffer.
            packet: Packet data.

        Returns:
            Unpacked whole chunks.

        """
        if isinstance(buffer, bytes):
            data = buffer
        else:
            start = buffer.tell()
            data = buffer.read(max(self._length, 0))
            buffer.seek(start, io.SEEK_SET)

        area, whole = self._length, whole_chunks_length(data)
        self._length = whole
        try:
            chunks = super().unpack(data[:whole], dict(packet, __whole_chunks__=True))
        finally:
            self._length = area
        self._option_padding += max(area, 0) - whole
        return chunks


@schema_final
class SCTP(Schema):
    """Header schema for SCTP packets.

    Note:
        Unlike :class:`~pcapkit.protocols.transport.tcp.schema.TCP` and
        :class:`~pcapkit.protocols.transport.udp.schema.UDP`, there is **no**
        payload field, since SCTP carries its user data inside DATA and I-DATA
        chunks rather than after the common header. See
        :meth:`SCTP._get_payload <pcapkit.protocols.transport.sctp.protocol.SCTP._get_payload>`
        for how the next layer is located.

    """

    #: Source port.
    srcport: 'Enum_AppType' = PortEnumField(length=2, namespace=Enum_AppType,
                                            proto=Enum_TransportProtocol.sctp)
    #: Destination port.
    dstport: 'Enum_AppType' = PortEnumField(length=2, namespace=Enum_AppType,
                                            proto=Enum_TransportProtocol.sctp)
    #: Verification tag.
    vtag: 'int' = UInt32Field()
    #: Checksum, as a CRC32c over the whole packet with this field zeroed.
    chksum: 'bytes' = BytesField(length=4)
    #: Chunks.
    chunks: 'list[Chunk]' = ChunkListField(
        length=lambda pkt: max(pkt['__length__'], 0),
        base_schema=Chunk,
        type_name='type',
        registry=Chunk.registry,
        option_length=padded_length,
        length_mimic=chunk_length_mimic,
    )
    # NOTE: Not an Extent: no Length bounds a packet, which ends after its last whole chunk (#4323).
    #: Octets captured after the last whole chunk, see :class:`ChunkListField`
    #: and :attr:`IPv4.trailer <pcapkit.protocols.internet.ipv4.schema.IPv4.trailer>`.
    trailer: 'bytes' = PayloadField(default=b'')

    if TYPE_CHECKING:
        def __init__(self, srcport: 'Enum_AppType | int', dstport: 'Enum_AppType | int',
                     vtag: 'int', chksum: 'bytes',
                     chunks: 'list[Chunk | bytes] | bytes',
                     trailer: 'bytes' = b'') -> 'None': ...

    def _frame_end_field(self) -> 'Optional[str]':
        """The field this header's packet runs to the end of its frame in.

        Returns:
            :attr:`trailer`, which keeps every octet past the last whole chunk,
            so a frame the capture cut short records its cut there, and never
            on :attr:`chunks`, whose buffer holds only the chunks it took
            (:issue:`2711`); the rebuild then reads as cut too (:issue:`3949`).

        .. versionadded:: 1.13.0

        """
        return 'trailer'
