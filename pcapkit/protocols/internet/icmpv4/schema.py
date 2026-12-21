# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for ICMP protocol"""

from typing import TYPE_CHECKING, cast

from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmp.type import Type as Enum_Type
from pcapkit.corekit.fields.ipaddress import IPv4AddressField, IPv6AddressField
from pcapkit.corekit.fields.misc import SchemaField, SwitchField
from pcapkit.corekit.fields.numbers import (EnumField, UInt8Field, UInt16Field, UInt32Field,
                                            UInt64Field)
from pcapkit.corekit.fields.strings import BitField, BytesField, PaddingField
from pcapkit.corekit.schema.short_read import carry_cut
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities.contextvars import frame_depth

__all__ = [
    'ICMPv4',

    'ICMPv4Type', 'Unknown', 'Echo', 'DestinationUnreachable', 'SourceQuench', 'Redirect',
    'RouterAdvertisement', 'RouterSolicitation', 'TimeExceeded', 'ParameterProblem', 'Timestamp',
    'Information', 'AddressMask', 'Traceroute', 'DatagramConversionError', 'WhereAreYou', 'IAmHere',
    'MobileRegistrationRequest', 'MobileRegistrationReply', 'DomainNameRequest', 'DomainNameReply',
    'SKIP', 'Photuris', 'ExperimentalMobility', 'ExtendedEchoRequest', 'ExtendedEchoReply',
]

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any

    from typing_extensions import TypedDict

    from pcapkit.corekit.fields.field import FieldBase as Field

    class SKIPVersion(TypedDict):
        """Version and reserved bits of a SKIP message."""

        #: Version.
        version: int
        #: Reserved.
        reserved: int

    class ExtendedEchoRequestFlags(TypedDict):
        """Reserved bits and L bit of an Extended Echo Request message."""

        #: Reserved.
        reserved: int
        #: Local.
        l: int

    class ExtendedEchoReplyFlags(TypedDict):
        """State and flags of an Extended Echo Reply message."""

        #: State.
        state: int
        #: Reserved.
        reserved: int
        #: Active.
        a: int
        #: IPv4.
        ipv4: int
        #: IPv6.
        ipv6: int


def icmpv4_data_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`ICMPv4.data` field.

    Args:
        pkt: Packet data.

    Returns:
        A :class:`~pcapkit.corekit.fields.misc.SchemaField` wrapped
        :class:`~pcapkit.protocols.internet.icmpv4.schema.ICMPv4Type` instance
        based on :attr:`ICMPv4.type <pcapkit.protocols.internet.icmpv4.schema.ICMPv4.type>`.

    """
    type = cast('Enum_Type', pkt['type'])
    schema = ICMPv4Type.registry[type]
    # NOTE: ``type``, ``code`` and ``checksum`` have already been deducted
    # from ``__length__``, so it is exactly the message body length.
    # NOTE: On its own a message is given the octets captured, so its body's length ends
    # with the data; inside a frame its lengths say where the message ends (#2848).
    packet = {} if frame_depth.get() else carry_cut({})
    return SchemaField(length=cast('int', pkt['__length__']), schema=schema, packet=packet)


@schema_final
class ICMPv4(Schema):
    """Header schema for ICMP packet."""

    #: ICMP type.
    type: 'Enum_Type' = EnumField(length=1, namespace=Enum_Type)
    #: ICMP code.
    code: 'int' = UInt8Field()
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Message body, selected by :attr:`type`.
    data: 'ICMPv4Type' = SwitchField(selector=icmpv4_data_selector)

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Type', code: 'int', checksum: 'bytes',  # pylint: disable=super-init-not-called,redefined-builtin,unused-argument
                     data: 'bytes | ICMPv4Type') -> 'None': ...  # pylint: disable=unused-argument


class ICMPv4Type(EnumSchema[Enum_Type]):
    """Header schema for ICMP type-specific message body."""

    __default__ = lambda: Unknown


@schema_final
class Unknown(ICMPv4Type):
    """Header schema for ICMP message of unknown type."""

    #: Message body.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class Echo(ICMPv4Type, code=[Enum_Type.Echo, Enum_Type.Echo_Reply]):
    """Header schema for ICMP Echo Request/Reply message."""

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class DestinationUnreachable(ICMPv4Type, code=Enum_Type.Destination_Unreachable):
    """Header schema for ICMP Destination Unreachable message.

    .. versionchanged:: 1.13.0

       The second word holds the length attribute (:rfc:`4884#section-4.1`).

    """

    #: Unused.
    unused: 'bytes' = PaddingField(length=1)
    #: Length attribute, in words.
    length: 'int' = UInt8Field()
    #: Next-hop MTU under code 4 (:rfc:`1191#section-4`), unused otherwise.
    unused_2: 'bytes' = PaddingField(length=2)
    #: Original datagram field, and the extension structure after it.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, unused: 'bytes', length: 'int', unused_2: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class SourceQuench(ICMPv4Type, code=Enum_Type.Source_Quench):
    """Header schema for ICMP Source Quench message.

    .. versionadded:: 1.13.0

    """

    #: Unused.
    unused: 'bytes' = PaddingField(length=4)
    #: Internet header plus the first eight octets of the original datagram's payload.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, unused: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class Redirect(ICMPv4Type, code=Enum_Type.Redirect):
    """Header schema for ICMP Redirect message.

    .. versionadded:: 1.13.0

    """

    #: Gateway internet address.
    gateway: 'IPv4Address' = IPv4AddressField()
    #: Internet header plus the first eight octets of the original datagram's payload.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, gateway: 'IPv4Address | str | bytes | int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class RouterAdvertisement(ICMPv4Type, code=Enum_Type.Router_Advertisement):
    """Header schema for ICMP Router Advertisement message.

    .. versionadded:: 1.13.0

    """

    #: Number of router addresses.
    num_addrs: 'int' = UInt8Field()
    #: Words of each router address entry.
    entry_size: 'int' = UInt8Field()
    #: Lifetime, in seconds.
    lifetime: 'int' = UInt16Field()
    #: Router address entries, and the octets after them.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, num_addrs: 'int', entry_size: 'int', lifetime: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class RouterSolicitation(ICMPv4Type, code=Enum_Type.Router_Solicitation):
    """Header schema for ICMP Router Solicitation message.

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'bytes' = PaddingField(length=4)
    #: Octets after the reserved word.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class TimeExceeded(ICMPv4Type, code=Enum_Type.Time_Exceeded):
    """Header schema for ICMP Time Exceeded message.

    .. versionchanged:: 1.13.0

       The second word holds the length attribute (:rfc:`4884#section-4.2`).

    """

    #: Unused.
    unused: 'bytes' = PaddingField(length=1)
    #: Length attribute, in words.
    length: 'int' = UInt8Field()
    #: Unused.
    unused_2: 'bytes' = PaddingField(length=2)
    #: Original datagram field, and the extension structure after it.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, unused: 'bytes', length: 'int', unused_2: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class ParameterProblem(ICMPv4Type, code=Enum_Type.Parameter_Problem):
    """Header schema for ICMP Parameter Problem message.

    .. versionchanged:: 1.13.0

       The second word holds the length attribute (:rfc:`4884#section-4.3`).

    """

    #: Pointer.
    pointer: 'int' = UInt8Field()
    #: Length attribute, in words.
    length: 'int' = UInt8Field()
    #: Unused.
    unused: 'bytes' = PaddingField(length=2)
    #: Original datagram field, and the extension structure after it.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, pointer: 'int', length: 'int', unused: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class Timestamp(ICMPv4Type, code=[Enum_Type.Timestamp, Enum_Type.Timestamp_Reply]):
    """Header schema for ICMP Timestamp and Timestamp Reply messages.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Originate timestamp.
    originate: 'int' = UInt32Field()
    #: Receive timestamp.
    receive: 'int' = UInt32Field()
    #: Transmit timestamp.
    transmit: 'int' = UInt32Field()
    #: Octets after the timestamps.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', originate: 'int', receive: 'int',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     transmit: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class Information(ICMPv4Type, code=[Enum_Type.Information_Request, Enum_Type.Information_Reply]):
    """Header schema for ICMP Information Request and Information Reply messages.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Octets after the sequence number.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class AddressMask(ICMPv4Type, code=[Enum_Type.Address_Mask_Request, Enum_Type.Address_Mask_Reply]):
    """Header schema for ICMP Address Mask Request and Address Mask Reply messages.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Address mask.
    mask: 'IPv4Address' = IPv4AddressField()
    #: Octets after the address mask.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', mask: 'IPv4Address | str | bytes | int',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class Traceroute(ICMPv4Type, code=Enum_Type.Traceroute):
    """Header schema for ICMP Traceroute message.

    .. versionadded:: 1.13.0

    """

    #: ID number.
    id: 'int' = UInt16Field()
    #: Unused.
    unused: 'bytes' = PaddingField(length=2)
    #: Outbound hop count.
    outbound_hop: 'int' = UInt16Field()
    #: Return hop count.
    return_hop: 'int' = UInt16Field()
    #: Output link speed.
    output_link_speed: 'int' = UInt32Field()
    #: Output link MTU.
    output_link_mtu: 'int' = UInt32Field()
    #: Octets after the output link MTU.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', unused: 'bytes', outbound_hop: 'int', return_hop: 'int',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     output_link_speed: 'int', output_link_mtu: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class DatagramConversionError(ICMPv4Type, code=Enum_Type.Datagram_Conversion_Error):
    """Header schema for ICMP Datagram Conversion Error message.

    .. versionadded:: 1.13.0

    """

    #: Pointer to problem area.
    pointer: 'int' = UInt32Field()
    #: Copy of the datagram that could not be converted.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, pointer: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class WhereAreYou(ICMPv4Type, code=Enum_Type.IPv6_Where_Are_You):
    """Header schema for ICMP IPv6 Where-Are-You message.

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'bytes' = PaddingField(length=4)
    #: Extensions.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class IAmHere(ICMPv4Type, code=Enum_Type.IPv6_I_Am_Here):
    """Header schema for ICMP IPv6 I-Am-Here message.

    .. versionadded:: 1.13.0

    """

    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Lifetime, in hundredths of seconds.
    lifetime: 'int' = UInt16Field()
    #: Extensions.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, seq: 'int', lifetime: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class MobileRegistrationRequest(ICMPv4Type, code=Enum_Type.Mobile_Registration_Request):
    """Header schema for ICMP Mobile Registration Request message.

    .. versionadded:: 1.13.0

    """

    #: Unused.
    unused: 'bytes' = PaddingField(length=2)
    #: Lifetime, in seconds.
    lifetime: 'int' = UInt16Field()
    #: Identification.
    identification: 'int' = UInt64Field()
    #: Home agent.
    home_agent: 'IPv6Address' = IPv6AddressField()
    #: Care-of address.
    care_of_address: 'IPv6Address' = IPv6AddressField()
    #: Extensions.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, unused: 'bytes', lifetime: 'int', identification: 'int',  # pylint: disable=super-init-not-called,unused-argument
                     home_agent: 'IPv6Address | str | bytes | int',  # pylint: disable=unused-argument
                     care_of_address: 'IPv6Address | str | bytes | int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class MobileRegistrationReply(ICMPv4Type, code=Enum_Type.Mobile_Registration_Reply):
    """Header schema for ICMP Mobile Registration Reply message.

    .. versionadded:: 1.13.0

    """

    #: Unused.
    unused: 'bytes' = PaddingField(length=2)
    #: Lifetime, in seconds.
    lifetime: 'int' = UInt16Field()
    #: Identification.
    identification: 'int' = UInt64Field()
    #: Extensions.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, unused: 'bytes', lifetime: 'int', identification: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class DomainNameRequest(ICMPv4Type, code=Enum_Type.Domain_Name_Request):
    """Header schema for ICMP Domain Name Request message.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Octets after the sequence number.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class DomainNameReply(ICMPv4Type, code=Enum_Type.Domain_Name_Reply):
    """Header schema for ICMP Domain Name Reply message.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt16Field()
    #: Time-to-live, in seconds, in two's complement.
    ttl: 'int' = UInt32Field()
    #: Names.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', ttl: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class SKIP(ICMPv4Type, code=Enum_Type.SKIP):
    """Header schema for ICMP SKIP message.

    .. versionadded:: 1.13.0

    """

    #: Version and reserved bits.
    version: 'SKIPVersion' = BitField(length=1, namespace={
        'version': (0, 4),
        'reserved': (4, 4),
    })
    #: Protocol.
    protocol: 'int' = UInt8Field()
    #: Port number.
    port: 'int' = UInt16Field()
    #: Algorithm lists.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, version: 'SKIPVersion', protocol: 'int', port: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class Photuris(ICMPv4Type, code=Enum_Type.Photuris):
    """Header schema for ICMP Photuris message.

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'bytes' = PaddingField(length=2)
    #: Pointer.
    pointer: 'int' = UInt16Field()
    #: Original internet headers plus the first eight octets of the payload.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', pointer: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class ExperimentalMobility(ICMPv4Type,
                           code=Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby):
    """Header schema for ICMP Experimental Mobility message.

    .. versionadded:: 1.13.0

    """

    #: Subtype.
    subtype: 'Enum_MobilitySubtype' = EnumField(length=1, namespace=Enum_MobilitySubtype)
    #: Reserved.
    reserved: 'bytes' = PaddingField(length=3)
    #: Body, as the subtype lays it out.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, subtype: 'Enum_MobilitySubtype', reserved: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class ExtendedEchoRequest(ICMPv4Type, code=Enum_Type.Extended_Echo_Request):
    """Header schema for ICMP Extended Echo Request message.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt8Field()
    #: Reserved bits and L bit.
    flags: 'ExtendedEchoRequestFlags' = BitField(length=1, namespace={
        'reserved': (0, 7),
        'l': (7, 1),
    })
    #: Extension structure.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', flags: 'ExtendedEchoRequestFlags',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class ExtendedEchoReply(ICMPv4Type, code=Enum_Type.Extended_Echo_Reply):
    """Header schema for ICMP Extended Echo Reply message.

    .. versionadded:: 1.13.0

    """

    #: Identifier.
    id: 'int' = UInt16Field()
    #: Sequence number.
    seq: 'int' = UInt8Field()
    #: State and flags.
    flags: 'ExtendedEchoReplyFlags' = BitField(length=1, namespace={
        'state': (0, 3),
        'reserved': (3, 2),
        'a': (5, 1),
        'ipv4': (6, 1),
        'ipv6': (7, 1),
    })
    #: Octets after the second word.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, id: 'int', seq: 'int', flags: 'ExtendedEchoReplyFlags',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument
