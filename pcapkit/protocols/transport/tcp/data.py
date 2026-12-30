# -*- coding: utf-8 -*-
"""data model for TCP protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from datetime import timedelta
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional, Union

    from pcapkit.const.reg.apptype import AppType
    from pcapkit.const.tcp.checksum import Checksum
    from pcapkit.const.tcp.encryption_protocol import EncryptionProtocol
    from pcapkit.const.tcp.exid import ExID
    from pcapkit.const.tcp.flags import Flags as TCP_Flags
    from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
    from pcapkit.const.tcp.mp_tcprst_reason import MPTCPRSTReason
    from pcapkit.const.tcp.option import Option as OptionNumber
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.corekit.infoclass import OrderedMultiInfo

    IPAddress = Union[IPv4Address, IPv6Address]

__all__ = [
    'TCP',

    'Flags', 'SACKBlock', 'SCPSExtendedCapability', 'ENOSuboption', 'ENOGlobalSuboption', 'ENOTEPSuboption',

    'Option',
    'UnassignedOption', 'EndOfOptionList', 'NoOperation', 'MaximumSegmentSize', 'WindowScale',
    'SACKPermitted', 'SACK', 'Echo', 'EchoReply', 'Timestamps', 'PartialOrderConnectionPermitted',
    'PartialOrderServiceProfile', 'CC', 'CCNew', 'CCEcho', 'AlternateChecksumRequest',
    'AlternateChecksumData', 'MD5Signature', 'SCPSCapabilities', 'SCPSExtendedCapabilities', 'SNACK',
    'RecordBoundary', 'CorruptionExperienced', 'QuickStartResponse', 'UserTimeout',
    'Authentication', 'FastOpenCookie', 'EncryptionNegotiation', 'AccurateECN', 'Experimental',

    'MPTCPCapableFlag',

    'MPTCP',
    'MPTCPUnknown', 'MPTCPCapable', 'MPTCPDSS', 'MPTCPAddAddress', 'MPTCPRemoveAddress',
    'MPTCPPriority', 'MPTCPFallback', 'MPTCPFastclose', 'MPTCPSubflowReset',

    'MPTCPJoin',
    'MPTCPJoinSYN', 'MPTCPJoinSYNACK', 'MPTCPJoinACK',
]


@info_final
class Flags(Data):
    """Data model for TCP flags."""

    #: ECN-nonce concealment protection.
    ns: 'bool'
    #: Congestion window reduced.
    cwr: 'bool'
    #: ECN-Echo.
    ece: 'bool'
    #: Urgent.
    urg: 'bool'
    #: Acknowledgment.
    ack: 'bool'
    #: Push function.
    psh: 'bool'
    #: Reset connection.
    rst: 'bool'
    #: Synchronize sequence numbers.
    syn: 'bool'
    #: Last packet from sender.
    fin: 'bool'
    #: Reserved bits 4-6 of octet 12, between the Data Offset and ``NS``.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, ns: 'bool', cwr: 'bool', ece: 'bool', urg: 'bool', ack: 'bool',
                     psh: 'bool', rst: 'bool', syn: 'bool', fin: 'bool', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class TCP(Protocol):
    """Data model for TCP packet."""

    #: Source port.
    srcport: 'AppType'
    #: Destination port.
    dstport: 'AppType'
    #: Sequence number.
    seq: 'int'
    #: Acknowledgment number.
    ack: 'int'
    #: Header length, i.e. the Data Offset in octets.
    hdr_len: 'int'
    #: Flags.
    flags: 'Flags'
    #: Window size.
    window_size: 'int'
    #: Checksum.
    checksum: 'bytes'
    #: Urgent pointer.
    urgent_pointer: 'int'

    if TYPE_CHECKING:
        #: TCP options.
        options: 'OrderedMultiInfo[OptionNumber, Option]'
        #: Octets of the option area after the End of Option List option.
        padding: 'bytes'
        #: Connection control flags.
        connection: 'TCP_Flags'
        #: Outcome of verifying :attr:`checksum`, present only when the
        #: enclosing IP layer verified it under
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.
        checksum_status: 'ChecksumStatus'

        def __init__(self, srcport: 'AppType', dstport: 'AppType', seq: 'int', ack: 'int', hdr_len: 'int',
                     flags: 'Flags', window_size: 'int', checksum: 'bytes', urgent_pointer: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class Option(Data):
    """Data model for TCP options."""

    #: Option kind.
    kind: 'OptionNumber'
    #: Option length.
    length: 'int'


@info_final
class UnassignedOption(Option):
    """Data model for unassigned TCP option."""

    #: Option data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class EndOfOptionList(Option):
    """Data model for TCP end of option list option."""

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class NoOperation(Option):
    """Data model for TCP no operation option."""

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MaximumSegmentSize(Option):
    """Data model for TCP maximum segment size option."""

    #: Maximum segment size.
    mss: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', mss: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class WindowScale(Option):
    """Data model for TCP window scale option."""

    #: Window scale.
    shift: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', shift: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SACKPermitted(Option):
    """Data model for TCP SACK permitted option."""

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SACKBlock(Data):
    """Data model for TCP SACK block."""

    #: Left edge.
    left: 'int'
    #: Right edge.
    right: 'int'

    if TYPE_CHECKING:
        def __init__(self, left: 'int', right: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SACK(Option):
    """Data model for TCP SACK option."""

    #: SACK blocks.
    sack: 'tuple[SACKBlock, ...]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', sack: 'tuple[SACKBlock, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Echo(Option):
    """Data model for TCP echo option."""

    #: Echo data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class EchoReply(Option):
    """Data model for TCP echo reply option."""

    #: Echo data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Timestamps(Option):
    """Data model for TCP timestamp option.

    .. versionchanged:: 1.1.0

       Renamed from ``Timestamp``, which :mod:`pcapkit.protocols.data`
       exported as ``TCP_Timestamp``; the export is ``TCP_Timestamps``.

    """

    #: Timestamp value.
    timestamp: 'int'
    #: Timestamp echo reply.
    echo: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', timestamp: 'int', echo: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PartialOrderConnectionPermitted(Option):
    """Data model for TCP partial order connection permitted option."""

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PartialOrderServiceProfile(Option):
    """Data model for TCP partial order connection service profile option.

    .. versionchanged:: 1.1.0

       Renamed from ``PartialOrderConnectionProfile``, which
       :mod:`pcapkit.protocols.data` exported as
       ``TCP_PartialOrderConnectionProfile``; the export is
       ``TCP_PartialOrderServiceProfile``.

    """

    #: Start flag.
    start: 'bool'
    #: End flag.
    end: 'bool'
    #: Reserved bits (``Filler``).
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', start: 'bool', end: 'bool', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CC(Option):
    """Data model for TCP CC option."""

    #: Connection count.
    cc: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', cc: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CCNew(Option):
    """Data model for TCP CC.NEW option."""

    #: Connection count.
    cc: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', cc: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CCEcho(Option):
    """Data model for TCP CC.ECHO option."""

    #: Connection count.
    cc: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', cc: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class AlternateChecksumRequest(Option):
    """Data model for TCP alternate checksum request option."""

    #: Checksum algorithm.
    chksum: 'Checksum'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', chksum: 'Checksum') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class AlternateChecksumData(Option):
    """Data model for TCP alternate checksum data option."""

    #: Checksum data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MD5Signature(Option):
    """Data model for TCP MD5 signature option."""

    #: MD5 signature.
    digest: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', digest: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SCPSCapabilities(Option):
    """Data model for TCP SCPS Capabilities option, the standard one of Length 4.

    .. versionadded:: 1.13.0

    """

    #: Best Effort Transport Service bit (``BETS``).
    bets: 'bool'
    #: Short form SNACK bit (``SN1``).
    sn1: 'bool'
    #: Long form SNACK bit (``SN2``).
    sn2: 'bool'
    #: Header compression bit (``Com``).
    com: 'bool'
    #: Network-layer timestamps bit (``NL Ts``).
    nlts: 'bool'
    #: Reserved bits of the bit-vector.
    reserved: 'int'
    #: Connection identifier.
    connection_id: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', bets: 'bool', sn1: 'bool', sn2: 'bool', com: 'bool', nlts: 'bool', reserved: 'int', connection_id: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SCPSExtendedCapability(Data):
    """Data model for an extended capability of a TCP SCPS Capabilities option.

    .. versionadded:: 1.13.0

    """

    #: Binding space identifier, from ``256`` where escaped by ``255``, or ``255`` or ``511`` for an escape cut short.
    binding: 'int'
    #: The four bits after the length, the first of the data, or reserved where ``binding`` is escaped.
    nibble: 'int'
    #: Extended capability data, the 16-bit words of its length, after the octets of an escaped ``binding``.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, binding: 'int', nibble: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SCPSExtendedCapabilities(Option):
    """Data model for TCP SCPS Capabilities option, extended, of a Length other than 4.

    .. versionadded:: 1.13.0

    """

    #: Extended capabilities, in order.
    capabilities: 'tuple[SCPSExtendedCapability, ...]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', capabilities: 'tuple[SCPSExtendedCapability, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SNACK(Option):
    """Data model for TCP selective negative acknowledgement option.

    .. versionadded:: 1.13.0

    """

    #: Offset of the first hole, in maximum-segment-sized units (``Hole1 Offset``).
    offset: 'int'
    #: Size of the first hole, in maximum-segment-sized units (``Hole1 Size``).
    size: 'int'
    #: SNACK Bit-Vector, a bit per maximum-sized segment after the hole; ``b''`` for none.
    bitvector: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', offset: 'int', size: 'int', bitvector: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class RecordBoundary(Option):
    """Data model for TCP record boundary option.

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CorruptionExperienced(Option):
    """Data model for TCP corruption experienced option.

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class QuickStartResponse(Option):
    """Data model for TCP quick start response option.

    .. versionchanged:: 1.5.0

       ``req_rate`` is an :obj:`int` rather than a :obj:`float`
       (:issue:`2167`).

    """

    #: Rate request, in kbps -- ``40 * 2 ** N`` for the Rate Request field
    #: ``N``, or ``0`` if ``N`` is ``0`` (:rfc:`4782` Section 3.1).
    req_rate: 'int'
    #: TTL difference.
    ttl_diff: 'int'
    #: QS nonce.
    nonce: 'int'
    #: Reserved bits before the rate request (``Resv.``).
    reserved: 'int'
    #: Reserved bits after the QS nonce (``R``).
    nonce_reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', req_rate: 'int', ttl_diff: 'int', nonce: 'int', reserved: 'int', nonce_reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UserTimeout(Option):
    """Data model for TCP user timeout option."""

    #: User timeout.
    timeout: 'timedelta'
    #: Granularity (``G``). The timeout is in minutes if set, in seconds if not.
    granularity: 'bool'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', timeout: 'timedelta', granularity: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Authentication(Option):
    """Data model for TCP authentication option."""

    #: Key ID.
    key_id: 'int'
    #: Receive next key ID.
    next_key_id: 'int'
    #: MAC.
    mac: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', key_id: 'int', next_key_id: 'int', mac: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class FastOpenCookie(Option):
    """Data model for TCP fast open cookie option.

    .. versionchanged:: 1.5.0

       ``cookie`` is ``b''`` rather than :obj:`None` for a cookie request
       (:issue:`2167`).

    """

    #: Cookie, ``b''`` for a cookie request.
    cookie: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', cookie: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class ENOSuboption(Data):
    """Data model for TCP encryption negotiation suboption.

    .. versionadded:: 1.13.0

    """


@info_final
class ENOGlobalSuboption(ENOSuboption):
    """Data model for TCP encryption negotiation global suboption.

    .. versionadded:: 1.13.0

    """

    #: Passive role bit (``b``).
    passive: 'bool'
    #: Application-aware bit (``a``).
    aware: 'bool'
    #: Zero bits (``z1`` to ``z3``).
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, passive: 'bool', aware: 'bool', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ENOTEPSuboption(ENOSuboption):
    """Data model for TCP encryption negotiation TEP identifier suboption.

    .. versionadded:: 1.13.0

    """

    #: TEP identifier.
    tep: 'EncryptionProtocol'
    #: Suboption data, :obj:`None` where ``v`` is unset.
    data: 'Optional[bytes]'
    #: Whether a length byte sizes ``data``.
    explicit: 'bool'

    if TYPE_CHECKING:
        def __init__(self, tep: 'EncryptionProtocol', data: 'Optional[bytes]', explicit: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class EncryptionNegotiation(Option):
    """Data model for TCP encryption negotiation option.

    .. versionadded:: 1.13.0

    """

    #: Suboptions of a SYN segment's option, in order.
    suboptions: 'tuple[ENOSuboption, ...]'
    #: Octets not read as suboptions, i.e. all of them outside a SYN segment
    #: or where a length byte makes the option ignored.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', suboptions: 'tuple[ENOSuboption, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class AccurateECN(Option):
    """Data model for TCP accurate ECN option, of either order.

    .. versionadded:: 1.13.0

    """

    #: ECT(0) byte counter field (``EE0B``), :obj:`None` where the Length leaves it out.
    ee0b: 'Optional[int]'
    #: CE byte counter field (``ECEB``), :obj:`None` where the Length leaves it out.
    eceb: 'Optional[int]'
    #: ECT(1) byte counter field (``EE1B``), :obj:`None` where the Length leaves it out.
    ee1b: 'Optional[int]'
    #: Octets past the whole fields, which a receiver ignores.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', ee0b: 'Optional[int]', eceb: 'Optional[int]', ee1b: 'Optional[int]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Experimental(Option):
    """Data model for TCP experimental option, of either kind.

    .. versionadded:: 1.13.0

    """

    #: Experiment Identifier (:rfc:`6994#section-3`), a member of
    #: :class:`~pcapkit.const.tcp.exid.ExID`, or the 16-bit code where none is
    #: one; :obj:`None` where the option holds fewer than two octets.
    exid: 'Optional[ExID | int]'
    #: Experiment's data, the octets past the ExID.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', exid: 'Optional[ExID | int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class MPTCP(Option):
    """Data model for TCP MPTCP option."""

    #: Subtype.
    subtype: 'MPTCPOption'


@info_final
class MPTCPUnknown(MPTCP):
    """Data model for TCP unknown MPTCP option."""

    #: Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPCapableFlag(Data):
    """Data model for TCP MPTCP capable option flags."""

    #: Checksum required flag.
    req: 'bool'
    #: Extensibility flag.
    ext: 'bool'
    #: Flag for not establishing new subflows to the source address (``C``).
    deny_join: 'bool'
    #: Reserved flags (``D`` to ``G``).
    reserved: 'int'
    #: HMAC algorithm flag (``H``), selecting HMAC-SHA1 under version 0
    #: (:rfc:`6824`) and HMAC-SHA256 under version 1 (:rfc:`8684`).
    hsa: 'bool'

    if TYPE_CHECKING:
        def __init__(self, req: 'bool', ext: 'bool', deny_join: 'bool', reserved: 'int', hsa: 'bool') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPCapable(MPTCP):
    """Data model for TCP ``MP_CAPABLE`` option.

    .. versionchanged:: 1.13.0

       :attr:`data` holds the octets after the flags of an option whose ``B``
       flag is set, which :rfc:`8684#section-3.1` gives no layout for
       (:issue:`4392`).

    """

    #: Version.
    version: 'int'
    #: Flags.
    flags: 'MPTCPCapableFlag'
    #: Option sender's key.
    skey: 'Optional[int]'
    #: Option receiver's key.
    rkey: 'Optional[int]'
    #: Data-level length.
    dl_len: 'Optional[int]'
    #: Checksum.
    checksum: 'Optional[bytes]'
    #: Octets after the flags, in place of the fields above, if ``B`` is set and
    #: the engine mimicked does not read those fields (:ref:`mimic-mode-tcp`);
    #: :data:`None` otherwise.
    data: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', version: 'int', flags: 'MPTCPCapableFlag', skey: 'Optional[int]', rkey: 'Optional[int]', dl_len: 'Optional[int]', checksum: 'Optional[bytes]', data: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class MPTCPJoin(MPTCP):
    """Data model for TCP ``MP_JOIN`` option."""

    #: Connection type.
    connection: 'TCP_Flags'


@info_final
class MPTCPJoinSYN(MPTCPJoin):
    """Data model for TCP ``MP_JOIN-SYN`` option."""

    #: Reserved.
    reserved: 'int'
    #: Backup path flag.
    backup: 'bool'
    #: Address ID.
    addr_id: 'int'
    #: Receiver's token.
    token: 'int'
    #: Sender's random number.
    nonce: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', connection: 'TCP_Flags', reserved: 'int', backup: 'bool', addr_id: 'int', token: 'int', nonce: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPJoinSYNACK(MPTCPJoin):
    """Data model for TCP ``MP_JOIN-SYNACK`` option."""

    #: Reserved.
    reserved: 'int'
    #: Backup path flag.
    backup: 'bool'
    #: Address ID.
    addr_id: 'int'
    #: Sender's truncated HMAC.
    hmac: 'bytes'
    #: Sender's random number.
    nonce: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', connection: 'TCP_Flags', reserved: 'int', backup: 'bool', addr_id: 'int', hmac: 'bytes', nonce: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPJoinACK(MPTCPJoin):
    """Data model for TCP ``MP_JOIN-ACK`` option."""

    #: Reserved.
    reserved: 'int'
    #: HMAC value.
    hmac: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', connection: 'TCP_Flags', reserved: 'int', hmac: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPDSS(MPTCP):
    """Data model for TCP ``DSS`` option."""

    #: Reserved.
    reserved: 'int'
    #: ``DATA_FIN`` flag.
    data_fin: 'bool'
    #: Data ACK is 8 octets (``a`` flag).
    ack_wide: 'bool'
    #: Data ACK.
    ack: 'Optional[int]'
    #: Data sequence number is 8 octets (``m`` flag).
    dsn_wide: 'bool'
    #: Data sequence number.
    dsn: 'Optional[int]'
    #: Subflow sequence number.
    ssn: 'Optional[int]'
    #: Data-level length.
    dl_len: 'Optional[int]'
    #: Checksum.
    checksum: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', reserved: 'int', data_fin: 'bool', ack_wide: 'bool', ack: 'Optional[int]', dsn_wide: 'bool', dsn: 'Optional[int]', ssn: 'Optional[int]', dl_len: 'Optional[int]', checksum: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPAddAddress(MPTCP):
    """Data model for TCP ``ADD_ADDR`` option."""

    #: IP version.
    version: 'int'
    #: Reserved.
    reserved: 'int'
    #: Echo flag.
    echo: 'bool'
    #: Address ID.
    addr_id: 'int'
    #: Address.
    addr: 'IPAddress'
    #: Port number.
    port: 'Optional[int]'
    #: Truncated HMAC.
    hmac: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', version: 'int', reserved: 'int', echo: 'bool', addr_id: 'int', addr: 'IPAddress', port: 'Optional[int]', hmac: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPRemoveAddress(MPTCP):
    """Data model for TCP ``REMOVE_ADDR`` option."""

    #: Reserved.
    reserved: 'int'
    #: Address ID.
    addr_id: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', reserved: 'int', addr_id: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPPriority(MPTCP):
    """Data model for TCP ``MP_PRIO`` option."""

    #: Reserved.
    reserved: 'int'
    #: Backup path flag.
    backup: 'bool'
    #: Address ID.
    addr_id: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', reserved: 'int', backup: 'bool', addr_id: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPFallback(MPTCP):
    """Data model for TCP ``MP_FAIL`` option."""

    #: Reserved.
    reserved: 'int'
    #: Data sequence number.
    dsn: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', reserved: 'int', dsn: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPFastclose(MPTCP):
    """Data model for TCP ``MP_FASTCLOSE`` option."""

    #: Reserved.
    reserved: 'int'
    #: Option receiver's key.
    rkey: 'int'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', reserved: 'int', rkey: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class MPTCPSubflowReset(MPTCP):
    """Data model for TCP ``MP_TCPRST`` option.

    .. versionadded:: 1.13.0

    """

    #: Flags ``U``, ``V`` and ``W``.
    reserved: 'int'
    #: Transient flag (``T``).
    transient: 'bool'
    #: Reason code.
    reason: 'MPTCPRSTReason'

    if TYPE_CHECKING:
        def __init__(self, kind: 'OptionNumber', length: 'int', subtype: 'MPTCPOption', reserved: 'int', transient: 'bool', reason: 'MPTCPRSTReason') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
