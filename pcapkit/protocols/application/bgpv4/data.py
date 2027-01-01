# -*- coding: utf-8 -*-
"""data models for BGPv4 protocol

Fields are named as :rfc:`4271#section-4` and the RFCs extending it name them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
    from typing import Optional, Union

    from pcapkit.const.bgp.afi import AFI as Enum_AFI
    from pcapkit.const.bgp.as_path_segment import ASPathSegment as Enum_ASPathSegment
    from pcapkit.const.bgp.capability import Capability as Enum_Capability
    from pcapkit.const.bgp.error_code import ErrorCode as Enum_ErrorCode
    from pcapkit.const.bgp.message_type import MessageType as Enum_MessageType
    from pcapkit.const.bgp.optional_parameter import OptionalParameter as Enum_OptionalParameter
    from pcapkit.const.bgp.origin import Origin as Enum_Origin
    from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute
    from pcapkit.const.bgp.route_refresh_subtype import \
        RouteRefreshSubtype as Enum_RouteRefreshSubtype
    from pcapkit.const.bgp.safi import SAFI as Enum_SAFI

__all__ = [
    'BGPv4', 'Message', 'Open', 'Update', 'Notification', 'RouteRefresh',
    'OptionalParameter', 'Capability', 'CapabilityValue', 'MultiprotocolExtensions', 'GracefulRestart',
    'GracefulRestartFamily', 'FourOctetAS', 'AddPath', 'AddPathFamily',
    'PathAttribute', 'AttributeValue', 'Origin', 'ASPath', 'ASPathSegment', 'Address', 'Integer', 'Aggregator',
    'Communities', 'ClusterList', 'ExtendedCommunities', 'LargeCommunities', 'LargeCommunity', 'MPReachNLRI',
    'MPUnreachNLRI', 'Prefix',
]


@info_final
class BGPv4(Protocol):
    """Data model for BGP-4 messages."""

    #: Marker.
    marker: 'bytes'
    #: Length of the message, the header included.
    length: 'int'
    #: Type.
    type: 'Enum_MessageType'
    #: The message past its header, decoded by :attr:`type`; raw octets for a
    #: KEEPALIVE, whose message is the header alone, and for a type with no
    #: format.
    message: 'Union[Message, bytes]'

    if TYPE_CHECKING:
        def __init__(self, marker: 'bytes', length: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     message: 'Union[Message, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


class Message(Data):
    """Data model for the message past a BGP header."""


@info_final
class Open(Message):
    """Data model for an OPEN message (:rfc:`4271#section-4.2`).

    One in the extended Optional Parameters format (:rfc:`9072#section-2`)
    holds its Extended Opt. Parm. Length as :attr:`extended_length`. Octets
    past the Optional Parameters are held as ``remainder``.

    """

    #: Version.
    version: 'int'
    #: My Autonomous System.
    my_as: 'int'
    #: Hold Time, in seconds.
    hold_time: 'int'
    #: BGP Identifier, a 4-octet unsigned integer (:rfc:`6286#section-2.1`).
    bgp_identifier: 'int'
    #: Optional Parameters Length, the Non-Ext OP Len of the extended format.
    parameters_length: 'int'
    #: Extended Opt. Parm. Length; :obj:`None` in the format of
    #: :rfc:`4271#section-4.2`.
    extended_length: 'Optional[int]'
    #: Optional Parameters.
    parameters: 'tuple[OptionalParameter, ...]'

    if TYPE_CHECKING:
        #: Octets past the Optional Parameters, which the builder writes back;
        #: present only then (:issue:`4079`).
        remainder: 'bytes'

        def __init__(self, version: 'int', my_as: 'int', hold_time: 'int', bgp_identifier: 'int',
                     parameters_length: 'int', extended_length: 'Optional[int]',
                     parameters: 'tuple[OptionalParameter, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class OptionalParameter(Data):
    """Data model for an Optional Parameter of an OPEN message (:rfc:`4271#section-4.2`)."""

    #: Parameter Type.
    type: 'Enum_OptionalParameter'
    #: Parameter Length.
    length: 'int'
    #: Parameter Value, the capabilities of a Capabilities parameter
    #: (:rfc:`5492#section-4`) that none runs past, else raw octets.
    value: 'Union[tuple[Capability, ...], bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_OptionalParameter', length: 'int',  # pylint: disable=redefined-builtin
                     value: 'Union[tuple[Capability, ...], bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Capability(Data):
    """Data model for a capability (:rfc:`5492#section-4`)."""

    #: Capability Code.
    code: 'Enum_Capability'
    #: Capability Length.
    length: 'int'
    #: Capability Value, decoded by the method
    #: :attr:`BGPv4.__capability__
    #: <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__capability__>`
    #: registers for :attr:`code`, or as raw octets where none is registered or
    #: the value breaks its format.
    value: 'Union[CapabilityValue, bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Capability', length: 'int',
                     value: 'Union[CapabilityValue, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


class CapabilityValue(Data):
    """Data model for the decoded value of a capability."""


@info_final
class MultiprotocolExtensions(CapabilityValue):
    """Data model for a Multiprotocol Extensions capability (:rfc:`4760#section-8`)."""

    #: Address Family Identifier.
    afi: 'Enum_AFI'
    #: Reserved.
    reserved: 'int'
    #: Subsequent Address Family Identifier.
    safi: 'Enum_SAFI'

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AFI', reserved: 'int', safi: 'Enum_SAFI') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class GracefulRestart(CapabilityValue):
    """Data model for a Graceful Restart capability (:rfc:`4724#section-3`)."""

    #: Restart Flags, of 4 bits.
    restart_flags: 'int'
    #: Restart Time, in seconds, of 12 bits.
    restart_time: 'int'
    #: The address families, in order.
    families: 'tuple[GracefulRestartFamily, ...]'

    if TYPE_CHECKING:
        def __init__(self, restart_flags: 'int', restart_time: 'int',
                     families: 'tuple[GracefulRestartFamily, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class GracefulRestartFamily(Data):
    """Data model for an address family of a Graceful Restart capability (:rfc:`4724#section-3`)."""

    #: Address Family Identifier.
    afi: 'Enum_AFI'
    #: Subsequent Address Family Identifier.
    safi: 'Enum_SAFI'
    #: Flags for Address Family.
    flags: 'int'

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AFI', safi: 'Enum_SAFI', flags: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class FourOctetAS(CapabilityValue):
    """Data model for a Support for 4-octet AS number capability (:rfc:`6793#section-3`)."""

    #: The speaker's AS number, of four octets.
    asn: 'int'

    if TYPE_CHECKING:
        def __init__(self, asn: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class AddPath(CapabilityValue):
    """Data model for an ADD-PATH capability (:rfc:`7911#section-4`)."""

    #: The address families, in order.
    families: 'tuple[AddPathFamily, ...]'

    if TYPE_CHECKING:
        def __init__(self, families: 'tuple[AddPathFamily, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class AddPathFamily(Data):
    """Data model for an address family of an ADD-PATH capability (:rfc:`7911#section-4`)."""

    #: Address Family Identifier.
    afi: 'Enum_AFI'
    #: Subsequent Address Family Identifier.
    safi: 'Enum_SAFI'
    #: Send/Receive.
    send_receive: 'int'

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AFI', safi: 'Enum_SAFI', send_receive: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Update(Message):
    """Data model for an UPDATE message (:rfc:`4271#section-4.3`)."""

    #: Withdrawn Routes Length.
    withdrawn_routes_length: 'int'
    #: Withdrawn Routes, as IPv4 prefixes; raw octets where they break that
    #: format.
    withdrawn_routes: 'Union[tuple[Prefix, ...], bytes]'
    #: Total Path Attribute Length.
    total_path_attribute_length: 'int'
    #: Path Attributes, in the order of the message.
    path_attributes: 'tuple[PathAttribute, ...]'
    #: Network Layer Reachability Information, as IPv4 prefixes; raw octets
    #: where it breaks that format.
    nlri: 'Union[tuple[Prefix, ...], bytes]'

    if TYPE_CHECKING:
        def __init__(self, withdrawn_routes_length: 'int', withdrawn_routes: 'Union[tuple[Prefix, ...], bytes]',
                     total_path_attribute_length: 'int', path_attributes: 'tuple[PathAttribute, ...]',
                     nlri: 'Union[tuple[Prefix, ...], bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Prefix(Data):
    """Data model for a prefix of IP address (:rfc:`4271#section-4.3`).

    One carrying a Path Identifier (:rfc:`7911#section-3`) holds it as
    ``path_id``, and one whose trailing bits, past :attr:`length`, are not
    zero holds them as ``trailing``, as an integer.

    """

    #: Length, in bits.
    length: 'int'
    #: Prefix.
    prefix: 'Union[IPv4Network, IPv6Network]'

    if TYPE_CHECKING:
        #: Path Identifier, which the builder writes back; present only then (:issue:`4079`).
        path_id: 'int'
        #: Trailing bits past :attr:`length`, which the builder writes back; present
        #: only where not zero (:issue:`4079`).
        trailing: 'int'

        def __init__(self, length: 'int', prefix: 'Union[IPv4Network, IPv6Network]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PathAttribute(Data):
    """Data model for a path attribute (:rfc:`4271#section-4.3`)."""

    #: Optional bit of the Attribute Flags.
    optional: 'bool'
    #: Transitive bit.
    transitive: 'bool'
    #: Partial bit.
    partial: 'bool'
    #: Extended Length bit.
    extended_length: 'bool'
    #: The unused lower-order four bits.
    unused: 'int'
    #: Attribute Type Code.
    type: 'Enum_PathAttribute'
    #: Attribute Length.
    length: 'int'
    #: Attribute Value, decoded by the method
    #: :attr:`BGPv4.__attribute__
    #: <pcapkit.protocols.application.bgpv4.protocol.BGPv4.__attribute__>`
    #: registers for :attr:`type`, or as raw octets where none is registered,
    #: the value breaks its format, or the AS number width it needs is not
    #: known.
    value: 'Union[AttributeValue, bytes]'

    if TYPE_CHECKING:
        def __init__(self, optional: 'bool', transitive: 'bool', partial: 'bool', extended_length: 'bool',
                     unused: 'int', type: 'Enum_PathAttribute', length: 'int',  # pylint: disable=redefined-builtin
                     value: 'Union[AttributeValue, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


class AttributeValue(Data):
    """Data model for the decoded value of a path attribute."""


@info_final
class Origin(AttributeValue):
    """Data model for an ORIGIN attribute (:rfc:`4271#section-5.1.1`)."""

    #: Origin.
    origin: 'Enum_Origin'

    if TYPE_CHECKING:
        def __init__(self, origin: 'Enum_Origin') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ASPath(AttributeValue):
    """Data model for an AS_PATH or AS4_PATH attribute (:rfc:`4271#section-4.3`,
    :rfc:`6793#section-3`)."""

    #: Path segments, in order.
    segments: 'tuple[ASPathSegment, ...]'
    #: Octets of each AS number, 2 or 4 (:rfc:`6793#section-4`).
    asn_length: 'int'

    if TYPE_CHECKING:
        def __init__(self, segments: 'tuple[ASPathSegment, ...]', asn_length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ASPathSegment(Data):
    """Data model for a path segment of an AS_PATH (:rfc:`4271#section-4.3`)."""

    #: Path segment type.
    type: 'Enum_ASPathSegment'
    #: Path segment length, the number of ASes.
    length: 'int'
    #: Path segment value, the AS numbers.
    asns: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_ASPathSegment', length: 'int',  # pylint: disable=redefined-builtin
                     asns: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Address(AttributeValue):
    """Data model for a NEXT_HOP attribute (:rfc:`4271#section-5.1.3`)."""

    #: IP address.
    address: 'IPv4Address'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv4Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Integer(AttributeValue):
    """Data model for an attribute of a 4-octet unsigned integer: a
    MULTI_EXIT_DISC, a LOCAL_PREF (:rfc:`4271#section-4.3`), an ORIGINATOR_ID
    (:rfc:`4456#section-8`) or an OTC (:rfc:`9234#section-5`)."""

    #: Unsigned integer.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Aggregator(AttributeValue):
    """Data model for an AGGREGATOR or AS4_AGGREGATOR attribute
    (:rfc:`4271#section-5.1.7`, :rfc:`6793#section-3`)."""

    #: The last AS number that formed the aggregate route.
    asn: 'int'
    #: IP address of the BGP speaker that formed it.
    address: 'IPv4Address'
    #: Octets of :attr:`asn`, 2 or 4 (:rfc:`6793#section-4`).
    asn_length: 'int'

    if TYPE_CHECKING:
        def __init__(self, asn: 'int', address: 'IPv4Address', asn_length: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Communities(AttributeValue):
    """Data model for a COMMUNITIES attribute (:rfc:`1997`)."""

    #: Communities, each of four octets.
    communities: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, communities: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ClusterList(AttributeValue):
    """Data model for a CLUSTER_LIST attribute (:rfc:`4456#section-8`)."""

    #: CLUSTER_ID values, each of four octets.
    cluster_ids: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, cluster_ids: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ExtendedCommunities(AttributeValue):
    """Data model for an EXTENDED_COMMUNITIES attribute (:rfc:`4360#section-2`)."""

    #: Extended communities, each its eight octets.
    communities: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, communities: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LargeCommunities(AttributeValue):
    """Data model for a LARGE_COMMUNITY attribute (:rfc:`8092#section-3`)."""

    #: Large communities.
    communities: 'tuple[LargeCommunity, ...]'

    if TYPE_CHECKING:
        def __init__(self, communities: 'tuple[LargeCommunity, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LargeCommunity(Data):
    """Data model for a large community (:rfc:`8092#section-3`)."""

    #: Global Administrator.
    global_administrator: 'int'
    #: Local Data Part 1.
    local_data_1: 'int'
    #: Local Data Part 2.
    local_data_2: 'int'

    if TYPE_CHECKING:
        def __init__(self, global_administrator: 'int', local_data_1: 'int', local_data_2: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MPReachNLRI(AttributeValue):
    """Data model for an MP_REACH_NLRI attribute (:rfc:`4760#section-3`)."""

    #: Address Family Identifier.
    afi: 'Enum_AFI'
    #: Subsequent Address Family Identifier.
    safi: 'Enum_SAFI'
    #: Length of Next Hop Network Address.
    next_hop_length: 'int'
    #: Network Address of Next Hop, the addresses of a family whose NLRI are
    #: prefixes, else raw octets.
    next_hop: 'Union[tuple[Union[IPv4Address, IPv6Address], ...], bytes]'
    #: Reserved.
    reserved: 'int'
    #: Network Layer Reachability Information, as prefixes for a family whose
    #: NLRI are, else raw octets.
    nlri: 'Union[tuple[Prefix, ...], bytes]'

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AFI', safi: 'Enum_SAFI', next_hop_length: 'int',
                     next_hop: 'Union[tuple[Union[IPv4Address, IPv6Address], ...], bytes]', reserved: 'int',
                     nlri: 'Union[tuple[Prefix, ...], bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MPUnreachNLRI(AttributeValue):
    """Data model for an MP_UNREACH_NLRI attribute (:rfc:`4760#section-4`)."""

    #: Address Family Identifier.
    afi: 'Enum_AFI'
    #: Subsequent Address Family Identifier.
    safi: 'Enum_SAFI'
    #: Withdrawn Routes, as :attr:`MPReachNLRI.nlri` holds its NLRI.
    withdrawn_routes: 'Union[tuple[Prefix, ...], bytes]'

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AFI', safi: 'Enum_SAFI',
                     withdrawn_routes: 'Union[tuple[Prefix, ...], bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Notification(Message):
    """Data model for a NOTIFICATION message (:rfc:`4271#section-4.5`)."""

    #: Error code.
    code: 'Enum_ErrorCode'
    #: Error subcode, the member of the registry of :attr:`code`'s subcodes
    #: where IANA keeps one, else an integer.
    subcode: 'int'
    #: Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_ErrorCode', subcode: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RouteRefresh(Message):
    """Data model for a ROUTE-REFRESH message (:rfc:`2918#section-3`, :rfc:`7313#section-3.2`)."""

    #: Address Family Identifier.
    afi: 'Enum_AFI'
    #: Message Subtype.
    subtype: 'Enum_RouteRefreshSubtype'
    #: Subsequent Address Family Identifier.
    safi: 'Enum_SAFI'
    #: Octets past the SAFI, the ORF entries of a Route Refresh
    #: (:rfc:`5291#section-4`).
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AFI', subtype: 'Enum_RouteRefreshSubtype', safi: 'Enum_SAFI',
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
