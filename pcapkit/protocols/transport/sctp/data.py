# -*- coding: utf-8 -*-
"""data model for SCTP protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional, Union

    from pcapkit.const.reg.apptype import AppType
    from pcapkit.const.sctp.cause_code import CauseCode
    from pcapkit.const.sctp.chunk import Chunk as ChunkType
    from pcapkit.const.sctp.parameter import Parameter as ParameterType
    from pcapkit.const.sctp.payload_protocol_identifier import PayloadProtocolIdentifier
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.corekit.infoclass import OrderedMultiInfo
    from pcapkit.corekit.multidict import OrderedMultiDict

    IPAddress = Union[IPv4Address, IPv6Address]

__all__ = [
    'SCTP',

    'DATAChunkFlags', 'TBitFlags', 'GapAckBlock', 'ForwardTSNStream', 'IForwardTSNStream',

    'Chunk',
    'UnknownChunk', 'DATAChunk', 'INITChunk', 'INITACKChunk', 'SACKChunk',
    'HeartbeatChunk', 'HeartbeatACKChunk', 'AbortChunk', 'ShutdownChunk',
    'ShutdownACKChunk', 'ErrorChunk', 'CookieEchoChunk', 'CookieACKChunk',
    'ShutdownCompleteChunk', 'IDATAChunk', 'PaddingChunk', 'ForwardTSNChunk',
    'IForwardTSNChunk',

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


@info_final
class DATAChunkFlags(Data):
    """Data model for SCTP DATA chunk flags."""

    #: Reserved bits, kept as received.
    reserved: 'int'
    #: (I)mmediate bit, i.e., request a SACK chunk without delay.
    I: 'bool'
    #: (U)nordered bit, i.e., no stream sequence number is assigned.
    U: 'bool'
    #: (B)eginning fragment bit.
    B: 'bool'
    #: (E)nding fragment bit.
    E: 'bool'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', I: 'bool', U: 'bool', B: 'bool', E: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class TBitFlags(Data):
    """Data model for SCTP chunk flags carrying only the T bit, i.e., ABORT and
    SHUTDOWN COMPLETE chunks."""

    #: Reserved bits, kept as received.
    reserved: 'int'
    #: T bit, i.e., the verification tag has been reflected.
    T: 'bool'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', T: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class GapAckBlock(Data):
    """Data model for SCTP SACK chunk gap ack blocks."""

    #: Start offset TSN of the gap ack block.
    start: 'int'
    #: End offset TSN of the gap ack block.
    end: 'int'

    if TYPE_CHECKING:
        def __init__(self, start: 'int', end: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ForwardTSNStream(Data):
    """Data model for SCTP FORWARD TSN chunk stream entries.

    .. versionadded:: 1.7.0

    """

    #: Stream identifier of the skipped stream.
    stream_id: 'int'
    #: Largest stream sequence number skipped in the stream.
    stream_seq: 'int'

    if TYPE_CHECKING:
        def __init__(self, stream_id: 'int', stream_seq: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class IForwardTSNStream(Data):
    """Data model for SCTP I-FORWARD-TSN chunk stream entries.

    .. versionadded:: 1.7.0

    """

    #: Stream identifier of the skipped stream.
    stream_id: 'int'
    #: Reserved bits, kept as received.
    reserved: 'int'
    #: (U)nordered bit, i.e., ``mid`` counts unordered messages.
    U: 'bool'
    #: Largest message identifier skipped in the stream.
    mid: 'int'

    if TYPE_CHECKING:
        def __init__(self, stream_id: 'int', reserved: 'int', U: 'bool', mid: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class ErrorCause(Data):
    """Data model for SCTP error causes."""

    #: Cause code.
    code: 'CauseCode'
    #: Cause length.
    length: 'int'

    if TYPE_CHECKING:
        #: Trailing padding octets, as captured; present only when they are
        #: not all zeros, or fewer than the ``length`` calls for (:issue:`1474`).
        #: Read back by ``from_data`` only, where fewer octets are honoured on
        #: the last item of its list alone and zero-filled to the full width
        #: anywhere else. ``make`` builds from keywords and takes no
        #: ``padding``: every item it builds is padded in zeros.
        padding: 'bytes'


@info_final
class UnknownCause(ErrorCause):
    """Data model for SCTP error causes with unknown cause codes."""

    #: Cause-specific information.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class InvalidStreamIdentifierCause(ErrorCause):
    """Data model for SCTP invalid stream identifier error cause."""

    #: Stream identifier of the offending DATA chunk.
    stream_id: 'int'
    #: Reserved field, kept as received.
    reserved: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', stream_id: 'int', reserved: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MissingMandatoryParameterCause(ErrorCause):
    """Data model for SCTP missing mandatory parameter error cause."""

    #: Number of missing parameters.
    num: 'int'
    #: Missing parameter types.
    types: 'tuple[ParameterType, ...]'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', num: 'int', types: 'tuple[ParameterType, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class StaleCookieCause(ErrorCause):
    """Data model for SCTP stale cookie error cause."""

    #: Measure of staleness, in microseconds.
    staleness: 'int'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', staleness: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class OutOfResourceCause(ErrorCause):
    """Data model for SCTP out of resource error cause."""

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnresolvableAddressCause(ErrorCause):
    """Data model for SCTP unresolvable address error cause."""

    #: The offending address parameter, complete with its type and length.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnrecognizedChunkTypeCause(ErrorCause):
    """Data model for SCTP unrecognized chunk type error cause."""

    #: The unrecognized chunk, complete with its type, flags and length.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class InvalidMandatoryParameterCause(ErrorCause):
    """Data model for SCTP invalid mandatory parameter error cause."""

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnrecognizedParametersCause(ErrorCause):
    """Data model for SCTP unrecognized parameters error cause."""

    #: The unrecognized parameters, complete with their types and lengths.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class NoUserDataCause(ErrorCause):
    """Data model for SCTP no user data error cause."""

    #: TSN of the offending DATA chunk.
    tsn: 'int'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', tsn: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CookieReceivedWhileShuttingDownCause(ErrorCause):
    """Data model for SCTP cookie received while shutting down error cause."""

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class RestartOfAnAssociationWithNewAddressesCause(ErrorCause):
    """Data model for SCTP restart of an association with new addresses error cause."""

    #: The new address parameters, complete with their types and lengths.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UserInitiatedAbortCause(ErrorCause):
    """Data model for SCTP user-initiated abort error cause."""

    #: Upper layer abort reason.
    info: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', info: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ProtocolViolationCause(ErrorCause):
    """Data model for SCTP protocol violation error cause."""

    #: Additional information.
    info: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'CauseCode', length: 'int', info: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class Parameter(Data):
    """Data model for SCTP chunk parameters."""

    #: Parameter type.
    type: 'ParameterType'
    #: Parameter length.
    length: 'int'

    if TYPE_CHECKING:
        #: Trailing padding octets, as captured; present only when they are
        #: not all zeros, or fewer than the ``length`` calls for (:issue:`1474`).
        #: Read back by ``from_data`` only, where fewer octets are honoured on
        #: the last item of its list alone and zero-filled to the full width
        #: anywhere else. ``make`` builds from keywords and takes no
        #: ``padding``: every item it builds is padded in zeros.
        padding: 'bytes'


@info_final
class UnknownParameter(Parameter):
    """Data model for SCTP chunk parameters with unknown types."""

    #: Parameter value.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class HeartbeatInfoParameter(Parameter):
    """Data model for SCTP heartbeat info parameter."""

    #: Sender-specific heartbeat info.
    info: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', info: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class IPv4AddressParameter(Parameter):
    """Data model for SCTP IPv4 address parameter."""

    #: IPv4 address of the sending endpoint.
    address: 'IPv4Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', address: 'IPv4Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class IPv6AddressParameter(Parameter):
    """Data model for SCTP IPv6 address parameter."""

    #: IPv6 address of the sending endpoint.
    address: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', address: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class StateCookieParameter(Parameter):
    """Data model for SCTP state cookie parameter."""

    #: State cookie.
    cookie: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', cookie: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnrecognizedParameter(Parameter):
    """Data model for SCTP unrecognized parameter parameter."""

    #: The unrecognized parameter, complete with its type and length.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CookiePreservativeParameter(Parameter):
    """Data model for SCTP cookie preservative parameter."""

    #: Suggested cookie life-span increment, in milliseconds.
    increment: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', increment: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class HostNameAddressParameter(Parameter):
    """Data model for SCTP host name address parameter."""

    #: Host name as captured, with any null terminator; a parsed name may lack one.
    name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SupportedAddressTypesParameter(Parameter):
    """Data model for SCTP supported address types parameter."""

    #: Supported address types, given as address parameter types.
    types: 'tuple[ParameterType, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', types: 'tuple[ParameterType, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PaddingParameter(Parameter):
    """Data model for SCTP padding parameter.

    .. versionadded:: 1.7.0

    """

    #: Padding data, which the receiver ignores.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SupportedExtensionsParameter(Parameter):
    """Data model for SCTP supported extensions parameter.

    .. versionadded:: 1.7.0

    """

    #: Chunk types of the extensions the sender supports.
    types: 'tuple[ChunkType, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', types: 'tuple[ChunkType, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ForwardTSNSupportedParameter(Parameter):
    """Data model for SCTP Forward-TSN-Supported parameter.

    .. versionadded:: 1.7.0

    """

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class Chunk(Data):
    """Data model for SCTP chunks."""

    #: Chunk type.
    type: 'ChunkType'
    #: Chunk length, excluding any trailing padding.
    length: 'int'

    if TYPE_CHECKING:
        #: Trailing padding octets, as captured; present only when they are
        #: not all zeros, or fewer than the ``length`` calls for (:issue:`1474`).
        #: Read back by ``from_data`` only, where fewer octets are honoured on
        #: the last item of its list alone and zero-filled to the full width
        #: anywhere else. ``make`` builds from keywords and takes no
        #: ``padding``: every item it builds is padded in zeros.
        padding: 'bytes'


@info_final
class UnknownChunk(Chunk):
    """Data model for SCTP chunks with unknown types."""

    #: Raw chunk flags.
    flags: 'bytes'
    #: Chunk value.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class DATAChunk(Chunk):
    """Data model for SCTP DATA chunks."""

    #: Chunk flags.
    flags: 'DATAChunkFlags'
    #: Transmission sequence number.
    tsn: 'int'
    #: Stream identifier.
    stream_id: 'int'
    #: Stream sequence number.
    stream_seq: 'int'
    #: Payload protocol identifier.
    ppid: 'PayloadProtocolIdentifier'
    #: User data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'DATAChunkFlags', tsn: 'int', stream_id: 'int', stream_seq: 'int', ppid: 'PayloadProtocolIdentifier', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class INITChunk(Chunk):
    """Data model for SCTP INIT chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Initiate tag.
    init_tag: 'int'
    #: Advertised receiver window credit.
    a_rwnd: 'int'
    #: Number of outbound streams.
    outbound_streams: 'int'
    #: Number of inbound streams.
    inbound_streams: 'int'
    #: Initial transmission sequence number.
    init_tsn: 'int'
    #: Optional and variable-length parameters, or the octets of the parameter
    #: area where one is malformed (:issue:`3221`).
    parameters: 'OrderedMultiInfo[ParameterType, Parameter] | bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', init_tag: 'int', a_rwnd: 'int', outbound_streams: 'int', inbound_streams: 'int', init_tsn: 'int', parameters: 'OrderedMultiDict[ParameterType, Parameter] | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class INITACKChunk(Chunk):
    """Data model for SCTP INIT ACK chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Initiate tag.
    init_tag: 'int'
    #: Advertised receiver window credit.
    a_rwnd: 'int'
    #: Number of outbound streams.
    outbound_streams: 'int'
    #: Number of inbound streams.
    inbound_streams: 'int'
    #: Initial transmission sequence number.
    init_tsn: 'int'
    #: Optional and variable-length parameters, or the octets of the parameter
    #: area where one is malformed (:issue:`3221`).
    parameters: 'OrderedMultiInfo[ParameterType, Parameter] | bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', init_tag: 'int', a_rwnd: 'int', outbound_streams: 'int', inbound_streams: 'int', init_tsn: 'int', parameters: 'OrderedMultiDict[ParameterType, Parameter] | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SACKChunk(Chunk):
    """Data model for SCTP SACK chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Cumulative TSN ack.
    cum_tsn_ack: 'int'
    #: Advertised receiver window credit.
    a_rwnd: 'int'
    #: Number of gap ack blocks.
    num_gap_blocks: 'int'
    #: Number of duplicate TSNs.
    num_dup_tsn: 'int'
    #: Gap ack blocks.
    gap_blocks: 'tuple[GapAckBlock, ...]'
    #: Duplicate TSNs.
    dup_tsn: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', cum_tsn_ack: 'int', a_rwnd: 'int', num_gap_blocks: 'int', num_dup_tsn: 'int', gap_blocks: 'tuple[GapAckBlock, ...]', dup_tsn: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class HeartbeatChunk(Chunk):
    """Data model for SCTP HEARTBEAT chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Heartbeat information parameters, or the octets of the parameter area
    #: where one is malformed (:issue:`3221`).
    parameters: 'OrderedMultiInfo[ParameterType, Parameter] | bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', parameters: 'OrderedMultiDict[ParameterType, Parameter] | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class HeartbeatACKChunk(Chunk):
    """Data model for SCTP HEARTBEAT ACK chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Heartbeat information parameters, or the octets of the parameter area
    #: where one is malformed (:issue:`3221`).
    parameters: 'OrderedMultiInfo[ParameterType, Parameter] | bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', parameters: 'OrderedMultiDict[ParameterType, Parameter] | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class AbortChunk(Chunk):
    """Data model for SCTP ABORT chunks."""

    #: Chunk flags.
    flags: 'TBitFlags'
    #: Zero or more error causes, or the octets of the cause area where one is
    #: malformed (:issue:`3221`).
    error: 'OrderedMultiInfo[CauseCode, ErrorCause] | bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'TBitFlags', error: 'OrderedMultiDict[CauseCode, ErrorCause] | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ShutdownChunk(Chunk):
    """Data model for SCTP SHUTDOWN chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Cumulative TSN ack.
    cum_tsn_ack: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', cum_tsn_ack: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ShutdownACKChunk(Chunk):
    """Data model for SCTP SHUTDOWN ACK chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ErrorChunk(Chunk):
    """Data model for SCTP ERROR chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: One or more error causes, or the octets of the cause area where one is
    #: malformed (:issue:`3221`).
    error: 'OrderedMultiInfo[CauseCode, ErrorCause] | bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', error: 'OrderedMultiDict[CauseCode, ErrorCause] | bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CookieEchoChunk(Chunk):
    """Data model for SCTP COOKIE ECHO chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: State cookie, as received in the INIT ACK chunk's state cookie parameter.
    cookie: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', cookie: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CookieACKChunk(Chunk):
    """Data model for SCTP COOKIE ACK chunks."""

    #: Raw chunk flags, kept as received.
    flags: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ShutdownCompleteChunk(Chunk):
    """Data model for SCTP SHUTDOWN COMPLETE chunks."""

    #: Chunk flags.
    flags: 'TBitFlags'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'TBitFlags') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class IDATAChunk(Chunk):
    """Data model for SCTP I-DATA chunks.

    .. versionadded:: 1.7.0

    """

    #: Chunk flags.
    flags: 'DATAChunkFlags'
    #: Transmission sequence number.
    tsn: 'int'
    #: Stream identifier.
    stream_id: 'int'
    #: Reserved field, kept as received.
    reserved: 'int'
    #: Message identifier.
    mid: 'int'
    #: Payload protocol identifier, carried by the first fragment of a user
    #: message alone; :obj:`None` on a later fragment.
    ppid: 'Optional[PayloadProtocolIdentifier]'
    #: Fragment sequence number, ``0`` on the first fragment, whose field
    #: holds the payload protocol identifier instead (:rfc:`8260#section-2.1`).
    fsn: 'int'
    #: User data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'DATAChunkFlags', tsn: 'int', stream_id: 'int', reserved: 'int', mid: 'int', ppid: 'Optional[PayloadProtocolIdentifier]', fsn: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PaddingChunk(Chunk):
    """Data model for SCTP PAD chunks.

    .. versionadded:: 1.7.0

    """

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: Padding data, which the receiver ignores.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ForwardTSNChunk(Chunk):
    """Data model for SCTP FORWARD TSN chunks.

    .. versionadded:: 1.7.0

    """

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: New cumulative TSN.
    new_cum_tsn: 'int'
    #: Skipped streams.
    streams: 'tuple[ForwardTSNStream, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', new_cum_tsn: 'int', streams: 'tuple[ForwardTSNStream, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class IForwardTSNChunk(Chunk):
    """Data model for SCTP I-FORWARD-TSN chunks.

    .. versionadded:: 1.7.0

    """

    #: Raw chunk flags, kept as received.
    flags: 'bytes'
    #: New cumulative TSN.
    new_cum_tsn: 'int'
    #: Skipped streams.
    streams: 'tuple[IForwardTSNStream, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'ChunkType', length: 'int', flags: 'bytes', new_cum_tsn: 'int', streams: 'tuple[IForwardTSNStream, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SCTP(Protocol):
    """Data model for SCTP packet."""

    #: Source port.
    srcport: 'AppType'
    #: Destination port.
    dstport: 'AppType'
    #: Verification tag.
    vtag: 'int'
    #: Checksum, as a CRC32c over the whole packet with this field zeroed.
    chksum: 'bytes'
    #: Chunks.
    chunks: 'OrderedMultiInfo[ChunkType, Chunk]'

    if TYPE_CHECKING:
        #: Octets captured after the last whole chunk, present only when there
        #: are any.
        trailer: 'bytes'
        #: Outcome of verifying :attr:`chksum`, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, srcport: 'AppType', dstport: 'AppType', vtag: 'int', chksum: 'bytes', chunks: 'OrderedMultiDict[ChunkType, Chunk]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
