# -*- coding: utf-8 -*-
"""data model for ICMP protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional

    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
    from pcapkit.const.icmp.type import Type as Enum_Type
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.protocols.internet.icmp.data import Extension, MobilityMessage

__all__ = [
    'ICMPv4',

    'Unknown', 'Echo', 'DestinationUnreachable', 'SourceQuench', 'Redirect', 'RouterAdvertisement',
    'RouterSolicitation', 'TimeExceeded', 'ParameterProblem', 'Timestamp', 'Information', 'AddressMask',
    'Traceroute', 'DatagramConversionError', 'WhereAreYou', 'IAmHere', 'MobileRegistrationRequest',
    'MobileRegistrationReply', 'DomainNameRequest', 'DomainNameReply', 'SKIP', 'Photuris',
    'ExperimentalMobility', 'ExtendedEchoRequest', 'ExtendedEchoReply',

    'RouterAddress', 'DiscoveryExtension', 'DomainName',
]


class ICMPv4(Protocol):
    """Data model for ICMP protocol.

    The fields below are the only ones every ICMP message shares
    (:rfc:`792`); what follows them is read entirely differently depending on
    :attr:`type`, which is why each message kind below adds its own fields
    rather than this base class growing a union of them all.

    """

    #: ICMP type.
    type: 'Enum_Type'
    #: ICMP code. Left untyped as a bare :obj:`int` here because its meaning
    #: is entirely :attr:`type`-dependent; each subclass below documents
    #: which registry (if any) its own ``code`` values are drawn from.
    code: 'int'
    #: Checksum.
    checksum: 'bytes'
    #: Message length, in octets, header included. ICMP messages carry no
    #: length field of their own -- this is simply how many octets
    #: :meth:`ICMPv4.read <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4.read>` was
    #: handed, kept here so the whole message can be told apart from a
    #: truncated capture.
    length: 'int'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`checksum`, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'


@info_final
class Unknown(ICMPv4):
    """Data model for ICMP packet of unknown type.

    ``code`` is read as a bare :obj:`int`, unless
    :data:`~pcapkit.protocols.internet.icmpv4.const.CODE_REGISTRIES` names a
    registry for the type, as for an Alternate Host Address message (type 6).

    """

    #: Message body, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class Echo(ICMPv4):
    """Data model for ICMP Echo Request/Reply message (types 8 and 0).

    .. seealso::

       * :class:`pcapkit.const.icmp.echo_code.EchoCode`
       * :class:`pcapkit.const.icmp.echo_reply_code.EchoReplyCode`

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Data, echoed back verbatim by a reply to the same identifier and
    #: sequence number.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,unused-argument


@info_final
class DestinationUnreachable(ICMPv4):
    """Data model for ICMP Destination Unreachable message (type 3).

    .. seealso::

       :class:`pcapkit.const.icmp.destination_unreachable_code.DestinationUnreachableCode`

    .. versionchanged:: 1.13.0

       ``unused`` holds only the first octet of the second word, as
       :rfc:`4884#section-4.1` lays the word out. New required fields
       ``datagram_length``, its second octet; ``next_hop_mtu``, its last two
       octets under code 4, and ``unused_2``, those under any other code; and
       ``extension``, the ICMP Extension Structure after the original datagram
       field (:issue:`2983`).

    """

    #: Unused, the first octet of the second word, as captured.
    unused: 'bytes'
    #: Length attribute, in 32-bit words, of the original datagram field
    #: (:rfc:`4884#section-4.1`), as captured; a zero says no extension
    #: structure follows (:rfc:`4884#section-5.4`).
    datagram_length: 'int'
    #: Next-Hop MTU, under code 4 (:rfc:`1191#section-4`); :data:`None` under
    #: any other code.
    next_hop_mtu: 'Optional[int]'
    #: Unused, the last two octets of the second word, as captured;
    #: :data:`None` under code 4.
    unused_2: 'Optional[bytes]'
    #: Original datagram field, the internet header plus leading octets of
    #: the original datagram, as captured.
    data: 'bytes'
    #: ICMP Extension Structure after the original datagram field.
    extension: 'Optional[Extension]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     unused: 'bytes', datagram_length: 'int', next_hop_mtu: 'Optional[int]',  # pylint: disable=unused-argument
                     unused_2: 'Optional[bytes]', data: 'bytes', extension: 'Optional[Extension]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class SourceQuench(ICMPv4):
    """Data model for ICMP Source Quench message (type 4), deprecated by :rfc:`6633`.

    .. seealso::

       :class:`pcapkit.const.icmp.source_quench_code.SourceQuenchCode`

    .. versionadded:: 1.13.0

    """

    #: Unused, as captured.
    unused: 'bytes'
    #: Internet header plus the first eight octets of the original
    #: datagram's payload, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     unused: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class Redirect(ICMPv4):
    """Data model for ICMP Redirect message (type 5).

    .. seealso::

       :class:`pcapkit.const.icmp.redirect_code.RedirectCode`

    .. versionadded:: 1.13.0

    """

    #: Gateway internet address, to send the datagram's traffic to.
    gateway: 'IPv4Address'
    #: Internet header plus the first eight octets of the original
    #: datagram's payload, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     gateway: 'IPv4Address', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class RouterAddress(Data):
    """Data model for a router address entry of a Router Advertisement message (:rfc:`1256#section-3`).

    .. versionadded:: 1.13.0

    """

    #: Router address.
    address: 'IPv4Address'
    #: Preference level, a signed 32-bit integer.
    preference: 'int'
    #: Words after the preference level, which an entry size over 2 holds and
    #: a receiver ignores, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv4Address', preference: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class RouterAdvertisement(ICMPv4):
    """Data model for ICMP Router Advertisement message (type 9).

    .. seealso::

       :class:`pcapkit.const.icmp.router_advertisement_code.RouterAdvertisementCode`

    .. versionadded:: 1.13.0

    """

    #: Number of router addresses.
    num_addrs: 'int'
    #: 32-bit words of each router address entry.
    entry_size: 'int'
    #: Lifetime, in seconds.
    lifetime: 'int'
    #: Router address entries; none where they are not decoded.
    entries: 'tuple[RouterAddress, ...]'
    #: Octets after the entries, which a receiver ignores, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     num_addrs: 'int', entry_size: 'int', lifetime: 'int', entries: 'tuple[RouterAddress, ...]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class RouterSolicitation(ICMPv4):
    """Data model for ICMP Router Solicitation message (type 10).

    .. seealso::

       :class:`pcapkit.const.icmp.router_solicitation_code.RouterSolicitationCode`

    .. versionadded:: 1.13.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Octets after the reserved word, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class TimeExceeded(ICMPv4):
    """Data model for ICMP Time Exceeded message (type 11).

    .. seealso::

       :class:`pcapkit.const.icmp.time_exceeded_code.TimeExceededCode`

    .. versionchanged:: 1.13.0

       ``unused`` holds only the first octet of the second word, as
       :rfc:`4884#section-4.2` lays the word out. New required fields
       ``datagram_length``, its second octet; ``unused_2``, its last two
       octets; and ``extension``, the ICMP Extension Structure after the
       original datagram field (:issue:`2983`).

    """

    #: Unused, the first octet of the second word, as captured.
    unused: 'bytes'
    #: Length attribute, in 32-bit words, of the original datagram field
    #: (:rfc:`4884#section-4.2`), as captured; a zero says no extension
    #: structure follows (:rfc:`4884#section-5.4`).
    datagram_length: 'int'
    #: Unused, the last two octets of the second word, as captured.
    unused_2: 'bytes'
    #: Original datagram field, the internet header plus leading octets of
    #: the original datagram, as captured.
    data: 'bytes'
    #: ICMP Extension Structure after the original datagram field.
    extension: 'Optional[Extension]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     unused: 'bytes', datagram_length: 'int', unused_2: 'bytes', data: 'bytes',  # pylint: disable=unused-argument
                     extension: 'Optional[Extension]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ParameterProblem(ICMPv4):
    """Data model for ICMP Parameter Problem message (type 12).

    .. seealso::

       :class:`pcapkit.const.icmp.parameter_problem_code.ParameterProblemCode`

    .. versionchanged:: 1.13.0

       ``unused`` holds only the last two octets of the second word, as
       :rfc:`4884#section-4.3` lays the word out. New required fields
       ``datagram_length``, its second octet, and ``extension``, the ICMP
       Extension Structure after the original datagram field (:issue:`2983`).

    """

    #: Pointer, identifying the octet of the original datagram that caused
    #: the error (:rfc:`792#page-5`); meaningless for codes other than
    #: ``0``, but read and written regardless, as the wire layout requires.
    pointer: 'int'
    #: Length attribute, in 32-bit words, of the original datagram field
    #: (:rfc:`4884#section-4.3`), as captured; a zero says no extension
    #: structure follows (:rfc:`4884#section-5.4`).
    datagram_length: 'int'
    #: Unused, the last two octets of the second word, as captured.
    unused: 'bytes'
    #: Original datagram field, the internet header plus leading octets of
    #: the original datagram, as captured.
    data: 'bytes'
    #: ICMP Extension Structure after the original datagram field.
    extension: 'Optional[Extension]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     pointer: 'int', datagram_length: 'int', unused: 'bytes', data: 'bytes',  # pylint: disable=unused-argument
                     extension: 'Optional[Extension]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class Timestamp(ICMPv4):
    """Data model for ICMP Timestamp and Timestamp Reply messages (types 13 and 14).

    .. seealso::

       * :class:`pcapkit.const.icmp.timestamp_code.TimestampCode`
       * :class:`pcapkit.const.icmp.timestamp_reply_code.TimestampReplyCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Originate timestamp, in milliseconds since midnight UT.
    originate: 'int'
    #: Receive timestamp.
    receive: 'int'
    #: Transmit timestamp.
    transmit: 'int'
    #: Octets after the timestamps, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', originate: 'int', receive: 'int', transmit: 'int',  # pylint: disable=redefined-builtin,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class Information(ICMPv4):
    """Data model for ICMP Information Request and Information Reply messages (types 15 and 16),
    deprecated by :rfc:`6918`.

    .. seealso::

       * :class:`pcapkit.const.icmp.information_request_code.InformationRequestCode`
       * :class:`pcapkit.const.icmp.information_reply_code.InformationReplyCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Octets after the sequence number, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,unused-argument


@info_final
class AddressMask(ICMPv4):
    """Data model for ICMP Address Mask Request and Address Mask Reply messages (types 17 and 18),
    deprecated by :rfc:`6918`.

    .. seealso::

       * :class:`pcapkit.const.icmp.address_mask_request_code.AddressMaskRequestCode`
       * :class:`pcapkit.const.icmp.address_mask_reply_code.AddressMaskReplyCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Address mask.
    mask: 'IPv4Address'
    #: Octets after the address mask, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', mask: 'IPv4Address', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,unused-argument


@info_final
class Traceroute(ICMPv4):
    """Data model for ICMP Traceroute message (type 30), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: ID number, copied from the IP Traceroute option of the outbound packet.
    id: 'int'
    #: Unused, as captured.
    unused: 'bytes'
    #: Outbound hop count.
    outbound_hop: 'int'
    #: Return hop count.
    return_hop: 'int'
    #: Output link speed, in bytes per second.
    output_link_speed: 'int'
    #: Output link MTU, in bytes.
    output_link_mtu: 'int'
    #: Octets after the output link MTU, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', unused: 'bytes', outbound_hop: 'int', return_hop: 'int',  # pylint: disable=redefined-builtin,unused-argument
                     output_link_speed: 'int', output_link_mtu: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class DatagramConversionError(ICMPv4):
    """Data model for ICMP Datagram Conversion Error message (type 31), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Pointer to the problem area, in octets from the start of :attr:`data`.
    pointer: 'int'
    #: Copy of the datagram that could not be converted, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     pointer: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class DiscoveryExtension(Data):
    """Data model for an extension of an IPv6 discovery message (draft-simpson-ipv6-discov-formats-02 section 2).

    .. versionadded:: 1.13.0

    """

    #: Extension type.
    type: 'int'
    #: Octets of :attr:`data`; :data:`None` for a Single Pad (type ``0``),
    #: which has no length.
    length: 'Optional[int]'
    #: Extension data, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'Optional[int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class WhereAreYou(ICMPv4):
    """Data model for ICMP IPv6 Where-Are-You message (type 33), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Extensions; none where they are not decoded.
    extensions: 'tuple[DiscoveryExtension, ...]'
    #: Octets of the extensions where they are not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', extensions: 'tuple[DiscoveryExtension, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class IAmHere(ICMPv4):
    """Data model for ICMP IPv6 I-Am-Here message (type 34), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Sequence number, the advertisements sent since the node was initialised.
    seq: 'int'
    #: Lifetime, in hundredths of seconds.
    lifetime: 'int'
    #: Extensions; none where they are not decoded.
    extensions: 'tuple[DiscoveryExtension, ...]'
    #: Octets of the extensions where they are not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     seq: 'int', lifetime: 'int', extensions: 'tuple[DiscoveryExtension, ...]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class MobileRegistrationRequest(ICMPv4):
    """Data model for ICMP Mobile Registration Request message (type 35), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Unused, as captured.
    unused: 'bytes'
    #: Lifetime, in seconds.
    lifetime: 'int'
    #: Identification, matching a reply to its request.
    identification: 'int'
    #: Home agent.
    home_agent: 'IPv6Address'
    #: Care-of address.
    care_of_address: 'IPv6Address'
    #: Extensions; none where they are not decoded.
    extensions: 'tuple[DiscoveryExtension, ...]'
    #: Octets of the extensions where they are not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     unused: 'bytes', lifetime: 'int', identification: 'int', home_agent: 'IPv6Address',  # pylint: disable=unused-argument
                     care_of_address: 'IPv6Address', extensions: 'tuple[DiscoveryExtension, ...]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class MobileRegistrationReply(ICMPv4):
    """Data model for ICMP Mobile Registration Reply message (type 36), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Unused, as captured.
    unused: 'bytes'
    #: Lifetime, in seconds.
    lifetime: 'int'
    #: Identification, copied from the request.
    identification: 'int'
    #: Extensions; none where they are not decoded.
    extensions: 'tuple[DiscoveryExtension, ...]'
    #: Octets of the extensions where they are not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     unused: 'bytes', lifetime: 'int', identification: 'int',  # pylint: disable=unused-argument
                     extensions: 'tuple[DiscoveryExtension, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class DomainNameRequest(ICMPv4):
    """Data model for ICMP Domain Name Request message (type 37), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Octets after the sequence number, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,unused-argument


@info_final
class DomainName(Data):
    """Data model for a name of a Domain Name Reply message (:rfc:`1788#section-1.3`).

    .. versionadded:: 1.13.0

    """

    #: Name in presentation form (:rfc:`1035#section-5.1`), the pointer followed.
    name: 'str'
    #: Every label of the name, the root's left out, the pointer followed.
    labels: 'tuple[bytes, ...]'
    #: How many of :attr:`labels` are written in full before the pointer.
    literal: 'int'
    #: Offset the compression pointer ending the name points to, from the
    #: message's Type field; :data:`None` where the root label ends it.
    pointer: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, name: 'str', labels: 'tuple[bytes, ...]', literal: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     pointer: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class DomainNameReply(ICMPv4):
    """Data model for ICMP Domain Name Reply message (type 38), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Identifier, copied from the request.
    id: 'int'
    #: Sequence number, copied from the request.
    seq: 'int'
    #: Time-to-live, in seconds the names may be cached, signed.
    ttl: 'int'
    #: Names; none where they are not decoded.
    names: 'tuple[DomainName, ...]'
    #: Octets of the names where they are not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', ttl: 'int', names: 'tuple[DomainName, ...]', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,unused-argument


@info_final
class SKIP(ICMPv4):
    """Data model for ICMP SKIP message (type 39), deprecated by :rfc:`6918`.

    .. versionadded:: 1.13.0

    """

    #: Version, ``1``.
    version: 'int'
    #: Reserved.
    reserved: 'int'
    #: Protocol of the communications end-point; zero for none.
    protocol: 'int'
    #: Port number of the communications end-point.
    port: 'int'
    #: Kij algorithms, most desirable first; :data:`None` where the lists are
    #: not decoded.
    kij: 'Optional[tuple[int, ...]]'
    #: Crypt algorithms.
    crypt: 'Optional[tuple[int, ...]]'
    #: MAC algorithms.
    mac: 'Optional[tuple[int, ...]]'
    #: Compression algorithms.
    compression: 'Optional[tuple[int, ...]]'
    #: Octets after the lists, or all of them where they are not decoded, as
    #: captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     version: 'int', reserved: 'int', protocol: 'int', port: 'int',  # pylint: disable=unused-argument
                     kij: 'Optional[tuple[int, ...]]', crypt: 'Optional[tuple[int, ...]]',  # pylint: disable=unused-argument
                     mac: 'Optional[tuple[int, ...]]', compression: 'Optional[tuple[int, ...]]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class Photuris(ICMPv4):
    """Data model for ICMP Photuris message (type 40).

    .. seealso::

       :class:`pcapkit.const.icmp.photuris_code.PhoturisCode`

    .. versionadded:: 1.13.0

    """

    #: Reserved, as captured.
    reserved: 'bytes'
    #: Pointer, the offset of the Security Parameters Index in the original datagram.
    pointer: 'int'
    #: Original internet headers plus the first eight octets of the payload, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'bytes', pointer: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExperimentalMobility(ICMPv4):
    """Data model for ICMP messages utilized by experimental mobility protocols (type 41).

    .. versionadded:: 1.13.0

    """

    #: Subtype (:rfc:`4065#section-8`).
    subtype: 'Enum_MobilitySubtype'
    #: Reserved, as captured, which an FMIPv4 :attr:`body` lays out (:rfc:`4988#section-5`).
    reserved: 'bytes'
    #: Body, as its subtype lays it out; :data:`None` where it is not decoded.
    body: 'Optional[MobilityMessage]'
    #: Octets after the body, or all of it where it is not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     subtype: 'Enum_MobilitySubtype', reserved: 'bytes', body: 'Optional[MobilityMessage]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExtendedEchoRequest(ICMPv4):
    """Data model for ICMP Extended Echo Request message (type 42).

    .. seealso::

       :class:`pcapkit.const.icmp.extended_echo_request_code.ExtendedEchoRequestCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int'
    #: Sequence number.
    seq: 'int'
    #: Reserved, the seven bits before :attr:`local`.
    reserved: 'int'
    #: L bit, set when the probed interface resides on the proxy node.
    local: 'bool'
    #: ICMP Extension Structure identifying the probed interface; :data:`None`
    #: where it is not decoded.
    extension: 'Optional[Extension]'
    #: Octets of the extension structure where it is not decoded, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', reserved: 'int', local: 'bool', extension: 'Optional[Extension]',  # pylint: disable=redefined-builtin,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExtendedEchoReply(ICMPv4):
    """Data model for ICMP Extended Echo Reply message (type 43).

    .. seealso::

       :class:`pcapkit.const.icmp.extended_echo_reply_code.ExtendedEchoReplyCode`

    .. versionadded:: 1.13.0

    """

    #: Identifier, copied from the request.
    id: 'int'
    #: Sequence number, copied from the request.
    seq: 'int'
    #: State of the ARP table entry for the probed interface.
    state: 'int'
    #: Reserved, the two bits after :attr:`state`.
    reserved: 'int'
    #: A bit, set when the probed interface is active.
    active: 'bool'
    #: 4 bit, set when IPv4 runs on the probed interface.
    ipv4: 'bool'
    #: 6 bit, set when IPv6 runs on the probed interface.
    ipv6: 'bool'
    #: Octets after the second word, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes', length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     id: 'int', seq: 'int', state: 'int', reserved: 'int', active: 'bool', ipv4: 'bool',  # pylint: disable=redefined-builtin,unused-argument
                     ipv6: 'bool', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument
