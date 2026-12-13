# -*- coding: utf-8 -*-
"""data models for DHCPv6

A DHCPv6 message is in one of four formats, each its own data model under
:class:`DHCPv6`. Each :class:`OptionData` subclass is the structure one or more
option codes carry, its fields named as its specification names them.

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional, Union
    from uuid import UUID

    from pcapkit.const.arp.hardware import Hardware as Enum_Hardware
    from pcapkit.const.dhcpv6.auth_protocol import AuthProtocol as Enum_AuthProtocol
    from pcapkit.const.dhcpv6.binding_status import BindingStatus as Enum_BindingStatus
    from pcapkit.const.dhcpv6.duid_type import DUIDType as Enum_DUIDType
    from pcapkit.const.dhcpv6.message_type import MessageType as Enum_MessageType
    from pcapkit.const.dhcpv6.ntp_suboption import NTPSuboption as Enum_NTPSuboption
    from pcapkit.const.dhcpv6.option import Option as Enum_Option
    from pcapkit.const.dhcpv6.query_type import QueryType as Enum_QueryType
    from pcapkit.const.dhcpv6.server_state import ServerState as Enum_ServerState
    from pcapkit.const.dhcpv6.status_code import StatusCode as Enum_StatusCode
    from pcapkit.protocols.application.bootp.data import BOOTP as Data_BOOTP
    from pcapkit.protocols.application.dhcpv4.data import DHCPv4 as Data_DHCPv4
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6AuthStatus

__all__ = [
    'DHCPv6', 'ClientServerMessage', 'RelayAgentMessage', 'DHCPv4Message', 'QueryFlags', 'FailoverMessage',
    'Option', 'OptionData',
    'DUID', 'DUID_LLT', 'DUID_EN', 'DUID_LL', 'DUID_UUID',
    'IANA', 'IATA', 'IAAddress', 'IAPD', 'IAPrefix',
    'OptionCodes', 'Number', 'RelayedMessage', 'Authentication', 'ReconfigureKey',
    'Address', 'Addresses', 'StatusCode', 'Empty', 'UserClass', 'VendorClass', 'VendorOption',
    'VendorOptions', 'Identifier', 'ReconfigureMessage', 'DomainName', 'DomainList', 'RemoteID', 'FQDNFlags',
    'ClientFQDN', 'Text', 'ArchitectureTypes', 'NetworkInterfaceIdentifier', 'LinkLayerAddress',
    'LeasequeryQuery', 'ClientData', 'LeasequeryRelayData', 'NTPServer', 'NTPServerSuboption',
    'EncapsulatedDHCPv4', 'BindingStatus', 'ConnectFlags', 'DNSRemovalInfo', 'DNSFlags', 'ProtocolVersion',
    'ReconfigureData', 'ServerFlags', 'ServerState',
    'S46Rule', 'S46Prefix', 'S46V4V6Binding', 'S46PortParameters', 'S46Container', 'FourRD',
    'FourRDMapRule', 'FourRDNonMapRule',
    'CivicAddressElement', 'GeoconfCivic', 'BootFileParameters', 'GeoLocation', 'RelaySuppliedOptions',
    'PDExclude', 'VirtualSubnetSelection', 'RDNSSSelection', 'KerberosPrincipalName', 'KerberosRealm',
    'KerberosKDC', 'RADIUSAttribute', 'RADIUS',
    'AddressSelection', 'AddressSelectionTable', 'MPLParameters', 'Prefix64', 'SZTPRedirect',
    'SLAPQuadrant', 'SLAPQuadrants', 'SvcParam', 'EncryptedDNS',
    'HomeNetworkInformation', 'MoSAddresses', 'MoSAddressSuboption', 'MoSDomains', 'MoSDomainSuboption',
    'HomeNetworkPrefix', 'AccessTechnologyType', 'AccessPointBSSID', 'IALL', 'LinkLayerAddresses',
    'DistributionManager', 'IASRv6Locator', 'IALocator',
]


class DHCPv6(Protocol):
    """Data model for a DHCPv6 message, of each format.

    The ``auth_status`` and ``auth_error`` keys record verifying the message's
    Authentication option, as
    :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` documents;
    they are present only where a
    :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6Context` was
    given and the message carries the option.

    """

    if TYPE_CHECKING:
        #: Outcome of verifying the Authentication option.
        auth_status: 'DHCPv6AuthStatus'
        #: Why it did not verify, or :obj:`None` where it did.
        auth_error: 'Optional[str]'


@info_final
class ClientServerMessage(DHCPv6):
    """Data model for a message of the client/server format (:rfc:`9915#section-8`)."""

    #: Message type.
    msg_type: 'Enum_MessageType'
    #: Transaction ID.
    transaction_id: 'int'
    #: Options.
    options: 'tuple[Option, ...]'
    #: Octets after the last whole option, an option the datagram ends inside.
    remainder: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'Enum_MessageType', transaction_id: 'int', options: 'tuple[Option, ...]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     remainder: 'bytes') -> 'None': ...


@info_final
class RelayAgentMessage(DHCPv6):
    """Data model for a message of the relay agent/server format (:rfc:`9915#section-9`)."""

    #: Message type, Relay-forward or Relay-reply.
    msg_type: 'Enum_MessageType'
    #: Hop count.
    hop_count: 'int'
    #: Link address.
    link_address: 'IPv6Address'
    #: Peer address.
    peer_address: 'IPv6Address'
    #: Options.
    options: 'tuple[Option, ...]'
    #: Octets after the last whole option, an option the datagram ends inside.
    remainder: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'Enum_MessageType', hop_count: 'int', link_address: 'IPv6Address',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     peer_address: 'IPv6Address', options: 'tuple[Option, ...]', remainder: 'bytes') -> 'None': ...


@info_final
class QueryFlags(Data):
    """Data model for the flags of a DHCPv4-query (:rfc:`7341#section-6.3`)."""

    #: Unicast flag.
    unicast: 'bool'
    #: The other bits, which must be zero.
    mbz: 'int'

    if TYPE_CHECKING:
        def __init__(self, unicast: 'bool', mbz: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DHCPv4Message(DHCPv6):
    """Data model for a DHCPv4-query or DHCPv4-response (:rfc:`7341#section-6`)."""

    #: Message type, DHCPv4-query or DHCPv4-response.
    msg_type: 'Enum_MessageType'
    #: Flags. A DHCPv4-query's, or a DHCPv4-response's 24 bits, none of which
    #: :rfc:`7341#section-6.4` defines.
    flags: 'Union[QueryFlags, int]'
    #: Options.
    options: 'tuple[Option, ...]'
    #: Octets after the last whole option, an option the datagram ends inside.
    remainder: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'Enum_MessageType', flags: 'Union[QueryFlags, int]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'tuple[Option, ...]', remainder: 'bytes') -> 'None': ...


@info_final
class FailoverMessage(DHCPv6):
    """Data model for a message of the failover format (:rfc:`8156#section-5.2`)."""

    #: Message type, BNDUPD to CONTACT.
    msg_type: 'Enum_MessageType'
    #: Transaction ID.
    transaction_id: 'int'
    #: Sent time, in seconds since midnight (UTC), January 1, 2000, modulo
    #: :math:`2^{32}`.
    sent_time: 'int'
    #: Options.
    options: 'tuple[Option, ...]'
    #: Octets after the last whole option, an option the datagram ends inside.
    remainder: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'Enum_MessageType', transaction_id: 'int', sent_time: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'tuple[Option, ...]', remainder: 'bytes') -> 'None': ...


class OptionData(Data):
    """Data model for the decoded data of an option."""


@info_final
class Option(Data):
    """Data model for an option (:rfc:`9915#section-21.1`).

    :attr:`data` holds the decoded data where the option's parser registers a
    decoder for :attr:`code` and reads it exactly, and the raw octets otherwise.

    """

    #: Option code.
    code: 'Enum_Option'
    #: Option length, of the data.
    length: 'int'
    #: Data, decoded or as raw octets.
    data: 'Union[OptionData, bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Option', length: 'int', data: 'Union[OptionData, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DUID(OptionData):
    """Data model for a DUID of a type with no layout decoded (:rfc:`9915#section-11`)."""

    #: DUID type.
    type: 'Enum_DUIDType'
    #: Identifier, the octets after the type.
    identifier: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_DUIDType', identifier: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class DUID_LLT(OptionData):
    """Data model for a DUID based on link-layer address plus time (:rfc:`9915#section-11.2`)."""

    #: DUID type, ``1``.
    type: 'Enum_DUIDType'
    #: Hardware type.
    hardware: 'Enum_Hardware'
    #: Time, in seconds since midnight UTC on January 1, 2000, modulo 2\ :sup:`32`.
    time: 'int'
    #: Link-layer address. A MAC address for an Ethernet or IEEE 802 type of six
    #: octets, the octets otherwise.
    address: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_DUIDType', hardware: 'Enum_Hardware', time: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     address: 'Union[str, bytes]') -> 'None': ...


@info_final
class DUID_EN(OptionData):
    """Data model for a DUID assigned by vendor based on enterprise number (:rfc:`9915#section-11.3`)."""

    #: DUID type, ``2``.
    type: 'Enum_DUIDType'
    #: Enterprise number.
    enterprise: 'int'
    #: Identifier.
    identifier: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_DUIDType', enterprise: 'int', identifier: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class DUID_LL(OptionData):
    """Data model for a DUID based on link-layer address (:rfc:`9915#section-11.4`)."""

    #: DUID type, ``3``.
    type: 'Enum_DUIDType'
    #: Hardware type.
    hardware: 'Enum_Hardware'
    #: Link-layer address, as :attr:`DUID_LLT.address` is.
    address: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_DUIDType', hardware: 'Enum_Hardware',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     address: 'Union[str, bytes]') -> 'None': ...


@info_final
class DUID_UUID(OptionData):
    """Data model for a DUID based on a UUID (:rfc:`9915#section-11.5`)."""

    #: DUID type, ``4``.
    type: 'Enum_DUIDType'
    #: UUID.
    uuid: 'UUID'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_DUIDType', uuid: 'UUID') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class IANA(OptionData):
    """Data model for the Identity Association for Non-temporary Addresses option
    (:rfc:`9915#section-21.4`)."""

    #: IAID.
    iaid: 'int'
    #: T1, in seconds.
    t1: 'int'
    #: T2, in seconds.
    t2: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, iaid: 'int', t1: 'int', t2: 'int', options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IATA(OptionData):
    """Data model for the Identity Association for Temporary Addresses option
    (:rfc:`8415#section-21.5`)."""

    #: IAID.
    iaid: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, iaid: 'int', options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IAAddress(OptionData):
    """Data model for the IA Address option (:rfc:`9915#section-21.6`)."""

    #: IPv6 address.
    address: 'IPv6Address'
    #: Preferred lifetime, in seconds.
    preferred_lifetime: 'int'
    #: Valid lifetime, in seconds.
    valid_lifetime: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv6Address', preferred_lifetime: 'int', valid_lifetime: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class IAPD(OptionData):
    """Data model for the Identity Association for Prefix Delegation option
    (:rfc:`9915#section-21.21`)."""

    #: IAID.
    iaid: 'int'
    #: T1, in seconds.
    t1: 'int'
    #: T2, in seconds.
    t2: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, iaid: 'int', t1: 'int', t2: 'int', options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IAPrefix(OptionData):
    """Data model for the IA Prefix option (:rfc:`9915#section-21.22`)."""

    #: Preferred lifetime, in seconds.
    preferred_lifetime: 'int'
    #: Valid lifetime, in seconds.
    valid_lifetime: 'int'
    #: Prefix length, in bits.
    prefix_length: 'int'
    #: IPv6 prefix, as its 16 octets carry it.
    prefix: 'IPv6Address'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, preferred_lifetime: 'int', valid_lifetime: 'int', prefix_length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     prefix: 'IPv6Address', options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class OptionCodes(OptionData):
    """Data model for an option carrying option codes, the Option Request option
    (:rfc:`9915#section-21.7`), the Echo Request option (:rfc:`4994#section-4`) and
    the S46 Priority option (:rfc:`8026#section-1.3`)."""

    #: Option codes.
    codes: 'tuple[Enum_Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, codes: 'tuple[Enum_Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Number(OptionData):
    """Data model for an option carrying one unsigned integer."""

    #: The integer.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RelayedMessage(OptionData):
    """Data model for the Relay Message option (:rfc:`9915#section-21.10`)."""

    #: The message relayed.
    message: 'DHCPv6'

    if TYPE_CHECKING:
        def __init__(self, message: 'DHCPv6') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ReconfigureKey(Data):
    """Data model for the authentication information of the Reconfiguration Key
    Authentication Protocol (:rfc:`9915#section-20.4.1`)."""

    #: Type. ``1`` for a reconfigure key, ``2`` for an HMAC-MD5 digest.
    type: 'int'
    #: Value, 16 octets.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class Authentication(OptionData):
    """Data model for the Authentication option (:rfc:`9915#section-21.11`)."""

    #: Protocol.
    protocol: 'Enum_AuthProtocol'
    #: Algorithm.
    algorithm: 'int'
    #: Replay detection method.
    rdm: 'int'
    #: Replay detection.
    replay: 'int'
    #: Authentication information. Decoded for the Reconfiguration Key
    #: Authentication Protocol, its octets otherwise.
    info: 'Union[ReconfigureKey, bytes]'

    if TYPE_CHECKING:
        def __init__(self, protocol: 'Enum_AuthProtocol', algorithm: 'int', rdm: 'int', replay: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     info: 'Union[ReconfigureKey, bytes]') -> 'None': ...


@info_final
class Address(OptionData):
    """Data model for an option carrying one IPv6 address."""

    #: IPv6 address.
    address: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Addresses(OptionData):
    """Data model for an option carrying a list of IPv6 addresses."""

    #: IPv6 addresses.
    addresses: 'tuple[IPv6Address, ...]'

    if TYPE_CHECKING:
        def __init__(self, addresses: 'tuple[IPv6Address, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class StatusCode(OptionData):
    """Data model for the Status Code option (:rfc:`9915#section-21.13`)."""

    #: Status code.
    status: 'Enum_StatusCode'
    #: Status message, or its octets where they are not UTF-8.
    message: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, status: 'Enum_StatusCode', message: 'Union[str, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Empty(OptionData):
    """Data model for an option carrying no data, such as the Rapid Commit option
    (:rfc:`9915#section-21.14`)."""

    if TYPE_CHECKING:
        #: Octets the option carries all the same, present only when there are
        #: any.
        excess: 'bytes'


@info_final
class UserClass(OptionData):
    """Data model for the User Class option (:rfc:`9915#section-21.15`)."""

    #: User class data, each opaque.
    classes: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, classes: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VendorClass(OptionData):
    """Data model for the Vendor Class option (:rfc:`9915#section-21.16`)."""

    #: Enterprise number.
    enterprise: 'int'
    #: Vendor class data, each opaque.
    classes: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, enterprise: 'int', classes: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VendorOption(Data):
    """Data model for an option of the Vendor-specific Information option."""

    #: Option code, the vendor's.
    code: 'int'
    #: Option data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VendorOptions(OptionData):
    """Data model for the Vendor-specific Information option (:rfc:`9915#section-21.17`)."""

    #: Enterprise number.
    enterprise: 'int'
    #: The vendor's options.
    options: 'tuple[VendorOption, ...]'

    if TYPE_CHECKING:
        def __init__(self, enterprise: 'int', options: 'tuple[VendorOption, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Identifier(OptionData):
    """Data model for an option carrying an opaque identifier, the Interface-Id
    option (:rfc:`9915#section-21.18`) and the Relay Agent Subscriber-ID option
    (:rfc:`4580#section-2`)."""

    #: The identifier, opaque.
    identifier: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, identifier: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ReconfigureMessage(OptionData):
    """Data model for the Reconfigure Message option (:rfc:`9915#section-21.19`)."""

    #: The message type the client is to send.
    msg_type: 'Enum_MessageType'

    if TYPE_CHECKING:
        def __init__(self, msg_type: 'Enum_MessageType') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DomainName(OptionData):
    """Data model for an option carrying one domain name, uncompressed
    (:rfc:`9915#section-10`)."""

    #: Name in presentation form, absolute, e.g. ``example.com.``.
    name: 'str'

    if TYPE_CHECKING:
        def __init__(self, name: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DomainList(OptionData):
    """Data model for an option carrying a list of domain names, uncompressed
    (:rfc:`9915#section-10`)."""

    #: Names in presentation form, absolute.
    names: 'tuple[str, ...]'

    if TYPE_CHECKING:
        def __init__(self, names: 'tuple[str, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RemoteID(OptionData):
    """Data model for the Relay Agent Remote-ID option (:rfc:`4649#section-3`)."""

    #: Enterprise number.
    enterprise: 'int'
    #: Remote ID, opaque.
    identifier: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, enterprise: 'int', identifier: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class FQDNFlags(Data):
    """Data model for the flags of the Client FQDN option (:rfc:`4704#section-4.1`)."""

    #: ``N`` flag. The server should perform no DNS updates.
    n: 'bool'
    #: ``O`` flag. The server has overridden the client's ``S`` flag.
    o: 'bool'
    #: ``S`` flag. The server should perform the AAAA RR updates.
    s: 'bool'
    #: The five bits before them, which must be zero.
    mbz: 'int'

    if TYPE_CHECKING:
        def __init__(self, n: 'bool', o: 'bool', s: 'bool', mbz: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ClientFQDN(OptionData):
    """Data model for the Client FQDN option (:rfc:`4704#section-4`)."""

    #: Flags.
    flags: 'FQDNFlags'
    #: Domain name in presentation form, ending in ``.`` where it is fully
    #: qualified, partial where not (:rfc:`4704#section-4.2`); empty where the
    #: option carries none.
    name: 'str'

    if TYPE_CHECKING:
        def __init__(self, flags: 'FQDNFlags', name: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Text(OptionData):
    """Data model for an option carrying text, such as a URL."""

    #: The text, or its octets where they do not decode as its option's text
    #: does.
    text: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, text: 'Union[str, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ArchitectureTypes(OptionData):
    """Data model for the Client System Architecture Type option (:rfc:`5970#section-3.3`)."""

    #: Processor architecture types, in order of preference.
    types: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, types: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class NetworkInterfaceIdentifier(OptionData):
    """Data model for the Client Network Interface Identifier option (:rfc:`5970#section-3.4`)."""

    #: Interface type, ``1`` for UNDI.
    type: 'int'
    #: Major revision.
    major: 'int'
    #: Minor revision.
    minor: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', major: 'int', minor: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class HomeNetworkPrefix(OptionData):
    """Data model for the MIPv6 Home Network Prefix option (:rfc:`6610#section-3.3`)."""

    #: Prefix length, in bits.
    prefix_length: 'int'
    #: Home network prefix.
    prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, prefix_length: 'int', prefix: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LinkLayerAddress(OptionData):
    """Data model for the Client Link-Layer Address option (:rfc:`6939#section-4`)."""

    #: Link-layer type, a hardware type.
    type: 'Enum_Hardware'
    #: Link-layer address, as :attr:`DUID_LLT.address` is.
    address: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Hardware', address: 'Union[str, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class LeasequeryQuery(OptionData):
    """Data model for the OPTION_LQ_QUERY option (:rfc:`5007#section-4.1.2.1`)."""

    #: Query type.
    query_type: 'Enum_QueryType'
    #: Link address, the link the query applies to, or ``::`` where unspecified.
    link_address: 'IPv6Address'
    #: Query options.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, query_type: 'Enum_QueryType', link_address: 'IPv6Address',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class ClientData(OptionData):
    """Data model for the OPTION_CLIENT_DATA option (:rfc:`5007#section-4.1.2.2`)."""

    #: Options of the client's binding.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LeasequeryRelayData(OptionData):
    """Data model for the OPTION_LQ_RELAY_DATA option (:rfc:`5007#section-4.1.2.4`)."""

    #: Peer address, of the relay agent the message was received from.
    peer_address: 'IPv6Address'
    #: The last relayed message received, without the client's Relay Message
    #: option.
    message: 'DHCPv6'

    if TYPE_CHECKING:
        def __init__(self, peer_address: 'IPv6Address', message: 'DHCPv6') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class HomeNetworkInformation(OptionData):
    """Data model for an option carrying the options of a home network, the
    Visited, Identified and Unrestricted Home Network Information options
    (:rfc:`6610#section-3.2`)."""

    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MoSAddressSuboption(Data):
    """Data model for a sub-option of the MoS IPv6 Address option (:rfc:`5678#section-4`)."""

    #: Sub-option code, the service it names, IS (1), CS (2) or ES (3).
    code: 'int'
    #: Addresses of the service's servers, in order of preference.
    addresses: 'tuple[IPv6Address, ...]'

    if TYPE_CHECKING:
        def __init__(self, code: 'int', addresses: 'tuple[IPv6Address, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MoSAddresses(OptionData):
    """Data model for the MoS IPv6 Address option (:rfc:`5678#section-4`)."""

    #: Sub-options.
    suboptions: 'tuple[MoSAddressSuboption, ...]'

    if TYPE_CHECKING:
        def __init__(self, suboptions: 'tuple[MoSAddressSuboption, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MoSDomainSuboption(Data):
    """Data model for a sub-option of the MoS Domain Name List option (:rfc:`5678#section-5`)."""

    #: Sub-option code, the service it names, IS (1), CS (2) or ES (3).
    code: 'int'
    #: Domain names of the service's servers, each ending in ``.``.
    names: 'tuple[str, ...]'

    if TYPE_CHECKING:
        def __init__(self, code: 'int', names: 'tuple[str, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MoSDomains(OptionData):
    """Data model for the MoS Domain Name List option (:rfc:`5678#section-5`)."""

    #: Sub-options.
    suboptions: 'tuple[MoSDomainSuboption, ...]'

    if TYPE_CHECKING:
        def __init__(self, suboptions: 'tuple[MoSDomainSuboption, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class NTPServerSuboption(Data):
    """Data model for a suboption of the NTP Server option (:rfc:`5908#section-4`)."""

    #: Suboption code.
    code: 'Enum_NTPSuboption'
    #: Suboption length.
    length: 'int'
    #: Suboption data. An IPv6 address for a server or multicast address, a
    #: domain name for a server FQDN, ending in ``.``, or the octets.
    data: 'Union[IPv6Address, str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_NTPSuboption', length: 'int', data: 'Union[IPv6Address, str, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long


@info_final
class NTPServer(OptionData):
    """Data model for the NTP Server option (:rfc:`5908#section-4`)."""

    #: Suboptions.
    suboptions: 'tuple[NTPServerSuboption, ...]'

    if TYPE_CHECKING:
        def __init__(self, suboptions: 'tuple[NTPServerSuboption, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class EncapsulatedDHCPv4(OptionData):
    """Data model for the DHCPv4 Message option (:rfc:`7341#section-7.1`)."""

    #: The DHCPv4 message, a member of the DHCP family.
    message: 'Union[Data_BOOTP, Data_DHCPv4]'

    if TYPE_CHECKING:
        def __init__(self, message: 'Union[Data_BOOTP, Data_DHCPv4]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class S46Rule(OptionData):
    """Data model for the S46 Rule option (:rfc:`7598#section-4.1`)."""

    #: ``F`` flag. The rule is a Forwarding Mapping Rule, used for forwarding,
    #: rather than a Basic Mapping Rule alone.
    f: 'bool'
    #: The seven reserved bits before it.
    reserved: 'int'
    #: Embedded Address bit length.
    ea_len: 'int'
    #: Length of the rule IPv4 prefix, in bits.
    prefix4_len: 'int'
    #: Rule IPv4 prefix, whose bits past its length must be zero.
    ipv4_prefix: 'IPv4Address'
    #: Length of the rule IPv6 prefix, in bits.
    prefix6_len: 'int'
    #: Rule IPv6 prefix, zero-filled past the octets of its length.
    ipv6_prefix: 'IPv6Address'
    #: Options encapsulated, such as its port parameters.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, f: 'bool', reserved: 'int', ea_len: 'int', prefix4_len: 'int', ipv4_prefix: 'IPv4Address',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     prefix6_len: 'int', ipv6_prefix: 'IPv6Address', options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class S46Prefix(OptionData):
    """Data model for an option carrying an IPv6 prefix of a softwire, the S46 DMR
    option (:rfc:`7598#section-4.3`) and the Softwire Source Binding Prefix Hint
    option (:rfc:`8539#section-6.1`)."""

    #: Prefix length, in bits.
    prefix6_len: 'int'
    #: IPv6 prefix, zero-filled past the octets of its length.
    ipv6_prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, prefix6_len: 'int', ipv6_prefix: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class S46V4V6Binding(OptionData):
    """Data model for the S46 IPv4/IPv6 Address Binding option (:rfc:`7598#section-4.4`)."""

    #: The CE's IPv4 address, full or shared.
    ipv4_address: 'IPv4Address'
    #: Length of the CE's IPv6 prefix, in bits.
    prefix6_len: 'int'
    #: The CE's IPv6 prefix, for its tunnel source, zero-filled past the
    #: octets of its length.
    ipv6_prefix: 'IPv6Address'
    #: Options encapsulated, such as its port parameters.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, ipv4_address: 'IPv4Address', prefix6_len: 'int', ipv6_prefix: 'IPv6Address',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class S46PortParameters(OptionData):
    """Data model for the S46 Port Parameters option (:rfc:`7598#section-4.5`)."""

    #: PSID offset, the bits of the excluded port range.
    offset: 'int'
    #: PSID length, the significant bits of the PSID.
    psid_len: 'int'
    #: Port Set Identifier as its 16 bits carry it, its value in the first
    #: ``psid_len`` bits and zero padding after.
    psid: 'int'

    if TYPE_CHECKING:
        def __init__(self, offset: 'int', psid_len: 'int', psid: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class S46Container(OptionData):
    """Data model for an option grouping the options of a softwire domain, the S46
    MAP-E, MAP-T and Lightweight 4over6 Container options (:rfc:`7598#section-5`)."""

    #: Options encapsulated, the domain's rules and Border Relays.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class FourRD(OptionData):
    """Data model for the OPTION_4RD option (:rfc:`7600#section-4.9`)."""

    #: Options encapsulated, the domain's mapping and non-mapping rules.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class FourRDMapRule(OptionData):
    """Data model for the OPTION_4RD_MAP_RULE option (:rfc:`7600#section-4.9`)."""

    #: Length of the rule IPv4 prefix, in bits.
    prefix4_len: 'int'
    #: Length of the rule IPv6 prefix, in bits.
    prefix6_len: 'int'
    #: EA-bits length.
    ea_len: 'int'
    #: ``W`` flag. Well-known ports are authorized.
    w: 'bool'
    #: The seven reserved bits after it.
    reserved: 'int'
    #: Rule IPv4 prefix, left-aligned.
    rule_ipv4_prefix: 'IPv4Address'
    #: Rule IPv6 prefix, left-aligned in the 12 octets carrying it, zero-filled
    #: past them.
    rule_ipv6_prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, prefix4_len: 'int', prefix6_len: 'int', ea_len: 'int', w: 'bool', reserved: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     rule_ipv4_prefix: 'IPv4Address', rule_ipv6_prefix: 'IPv6Address') -> 'None': ...


@info_final
class FourRDNonMapRule(OptionData):
    """Data model for the OPTION_4RD_NON_MAP_RULE option (:rfc:`7600#section-4.9`)."""

    #: ``H`` flag. The domain's topology is hub-and-spoke.
    h: 'bool'
    #: The six bits after it, which must be zero.
    reserved: 'int'
    #: ``T`` flag. A tunnel traffic class is provided.
    t: 'bool'
    #: Tunnel traffic class.
    traffic_class: 'int'
    #: Domain PMTU, in octets.
    domain_pmtu: 'int'

    if TYPE_CHECKING:
        def __init__(self, h: 'bool', reserved: 'int', t: 'bool', traffic_class: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     domain_pmtu: 'int') -> 'None': ...


@info_final
class AccessTechnologyType(OptionData):
    """Data model for the Access-Technology-Type option (:rfc:`7839#section-5.1`)."""

    #: Reserved octet, which must be zero.
    reserved: 'int'
    #: Access technology type.
    att: 'int'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', att: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class AccessPointBSSID(OptionData):
    """Data model for the Access-Point-BSSID option (:rfc:`7839#section-5.2.3`)."""

    #: BSSID of the access point, a MAC address.
    bssid: 'str'

    if TYPE_CHECKING:
        def __init__(self, bssid: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class BindingStatus(OptionData):
    """Data model for the OPTION_F_BINDING_STATUS option (:rfc:`8156#section-5.5.1`)."""

    #: Binding status, of a lease on an address or a prefix.
    status: 'Enum_BindingStatus'

    if TYPE_CHECKING:
        def __init__(self, status: 'Enum_BindingStatus') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ConnectFlags(OptionData):
    """Data model for the OPTION_F_CONNECT_FLAGS option (:rfc:`8156#section-5.5.2`)."""

    #: ``F`` flag, FIXED_PD_LENGTH. The prefixes delegated from one delegable
    #: prefix have one length.
    f: 'bool'
    #: The fifteen bits before it, which must be zero.
    mbz: 'int'

    if TYPE_CHECKING:
        def __init__(self, f: 'bool', mbz: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DNSRemovalInfo(OptionData):
    """Data model for the OPTION_F_DNS_REMOVAL_INFO option (:rfc:`8156#section-5.5.3`)."""

    #: Encapsulated options, the DNS name entered and the flags to remove it by.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DNSFlags(OptionData):
    """Data model for the OPTION_F_DNS_FLAGS option (:rfc:`8156#section-5.5.3.3`)."""

    #: ``U`` flag, USING_REQUESTED_FQDN. The name came from the client's FQDN.
    u: 'bool'
    #: ``S`` flag, SYNTHESIZED_NAME. The name was synthesized.
    s: 'bool'
    #: ``R`` flag, REV_UPTODATE. The reverse zone is up to date.
    r: 'bool'
    #: ``F`` flag, FWD_UPTODATE. The forward zone is up to date.
    f: 'bool'
    #: The twelve bits before them, which must be zero.
    mbz: 'int'

    if TYPE_CHECKING:
        def __init__(self, u: 'bool', s: 'bool', r: 'bool', f: 'bool', mbz: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ProtocolVersion(OptionData):
    """Data model for the OPTION_F_PROTOCOL_VERSION option (:rfc:`8156#section-5.5.11`)."""

    #: Major version of the failover protocol.
    major: 'int'
    #: Minor version of the failover protocol.
    minor: 'int'

    if TYPE_CHECKING:
        def __init__(self, major: 'int', minor: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ReconfigureData(OptionData):
    """Data model for the OPTION_F_RECONFIGURE_DATA option (:rfc:`8156#section-5.5.13`)."""

    #: Reconfigure time, when the key was created. It is an absolute time, in
    #: seconds since midnight, January 1, 2000 UTC, modulo ``2**32``.
    time: 'int'
    #: The reconfigure key.
    key: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, time: 'int', key: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ServerFlags(OptionData):
    """Data model for the OPTION_F_SERVER_FLAGS option (:rfc:`8156#section-5.5.15`)."""

    #: ``A`` flag, ACK_STARTUP. The last of these options received had the
    #: ``S`` flag set.
    a: 'bool'
    #: ``S`` flag, STARTUP. The server is in the STARTUP state.
    s: 'bool'
    #: ``C`` flag, COMMUNICATED. The server has communicated with its partner.
    c: 'bool'
    #: The five bits before them, which must be zero.
    mbz: 'int'

    if TYPE_CHECKING:
        def __init__(self, a: 'bool', s: 'bool', c: 'bool', mbz: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ServerState(OptionData):
    """Data model for the OPTION_F_SERVER_STATE option (:rfc:`8156#section-5.5.16`)."""

    #: Failover endpoint state of the server sending it.
    state: 'Enum_ServerState'

    if TYPE_CHECKING:
        def __init__(self, state: 'Enum_ServerState') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class CivicAddressElement(Data):
    """Data model for a civic address element (:rfc:`4776#section-3.3`)."""

    #: CAtype, what the value describes.
    ca_type: 'int'
    #: CAvalue, kept as its octets where they are not UTF-8.
    ca_value: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, ca_type: 'int', ca_value: 'Union[str, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class GeoconfCivic(OptionData):
    """Data model for the OPTION_GEOCONF_CIVIC option (:rfc:`4776#section-3.2`)."""

    #: To which location the entry refers, the server's, the network element's
    #: closest to the client or the client's.
    what: 'int'
    #: Two-letter ISO 3166 country code, kept as its octets where they are not ASCII.
    country_code: 'Union[str, bytes]'
    #: Civic address elements.
    elements: 'tuple[CivicAddressElement, ...]'

    if TYPE_CHECKING:
        def __init__(self, what: 'int', country_code: 'Union[str, bytes]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     elements: 'tuple[CivicAddressElement, ...]') -> 'None': ...


@info_final
class BootFileParameters(OptionData):
    """Data model for the Boot File Parameters option (:rfc:`5970#section-3.2`)."""

    #: Parameters, in order, each kept as its octets where they are not UTF-8.
    parameters: 'tuple[Union[str, bytes], ...]'

    if TYPE_CHECKING:
        def __init__(self, parameters: 'tuple[Union[str, bytes], ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class GeoLocation(OptionData):
    """Data model for the GeoLoc option, of version 1 (:rfc:`6225#section-2.1`)."""

    #: Latitude uncertainty, encoded.
    lat_unc: 'int'
    #: Latitude, in degrees, positive north of the equator.
    latitude: 'float'
    #: Longitude uncertainty, encoded.
    long_unc: 'int'
    #: Longitude, in degrees, positive east of the Prime Meridian.
    longitude: 'float'
    #: Altitude type, unknown, meters or floors.
    atype: 'int'
    #: Altitude uncertainty, encoded.
    alt_unc: 'int'
    #: Altitude, in the unit its type names.
    altitude: 'float'
    #: Version.
    ver: 'int'
    #: The three reserved bits after it.
    res: 'int'
    #: Map datum of the coordinates.
    datum: 'int'

    if TYPE_CHECKING:
        def __init__(self, lat_unc: 'int', latitude: 'float', long_unc: 'int', longitude: 'float', atype: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     alt_unc: 'int', altitude: 'float', ver: 'int', res: 'int', datum: 'int') -> 'None': ...


@info_final
class RelaySuppliedOptions(OptionData):
    """Data model for the Relay-Supplied Options option (:rfc:`6422#section-3`)."""

    #: Options the relay agent supplies.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PDExclude(OptionData):
    """Data model for the Prefix Exclude option (:rfc:`6603#section-4.2`)."""

    #: Length of the excluded prefix, in bits.
    prefix_len: 'int'
    #: IPv6 subnet ID, the bits of the excluded prefix past the delegated
    #: prefix's length, as its octets.
    subnet_id: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, prefix_len: 'int', subnet_id: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VirtualSubnetSelection(OptionData):
    """Data model for the Virtual Subnet Selection option (:rfc:`6607#section-3.4`)."""

    #: Type of its VSS information.
    type: 'int'
    #: VSS information, an NVT ASCII VPN identifier for type 0, kept as its
    #: octets where they are not ASCII, and the octets otherwise.
    information: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', information: 'Union[str, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class RDNSSSelection(OptionData):
    """Data model for the RDNSS Selection option (:rfc:`6731#section-4.2`)."""

    #: IPv6 address of the recursive name server.
    address: 'IPv6Address'
    #: The six reserved bits before its preference.
    reserved: 'int'
    #: Preference, ``0b01`` high, ``0b00`` medium and ``0b11`` low.
    prf: 'int'
    #: Domains and networks it has special knowledge of, in presentation form,
    #: absolute.
    names: 'tuple[str, ...]'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv6Address', reserved: 'int', prf: 'int', names: 'tuple[str, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KerberosPrincipalName(OptionData):
    """Data model for the Kerberos Principal Name option (:rfc:`6784#section-3.1`), a
    DER ``PrincipalName`` (:rfc:`4120#section-5.2.2`)."""

    #: Name type (:rfc:`4120#section-6.2`).
    name_type: 'int'
    #: Components of the name, in order.
    names: 'tuple[str, ...]'

    if TYPE_CHECKING:
        def __init__(self, name_type: 'int', names: 'tuple[str, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KerberosRealm(OptionData):
    """Data model for the Kerberos Realm Name and Default Realm Name options
    (:rfc:`6784#section-3.2`, :rfc:`6784#section-3.3`), a DER ``Realm``
    (:rfc:`4120#section-5.2.2`)."""

    #: Realm name.
    realm: 'str'

    if TYPE_CHECKING:
        def __init__(self, realm: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class KerberosKDC(OptionData):
    """Data model for the Kerberos KDC option (:rfc:`6784#section-3.4`)."""

    #: Priority, as of a DNS SRV record (:rfc:`2782`).
    priority: 'int'
    #: Weight, as of a DNS SRV record (:rfc:`2782`).
    weight: 'int'
    #: Transport type, ``1`` UDP, ``2`` TCP and ``3`` TLS.
    transport_type: 'int'
    #: Port number the KDC listens on.
    port: 'int'
    #: IPv6 address of the KDC.
    address: 'IPv6Address'
    #: Name of the realm it serves, kept as the octets of its DER ``Realm``
    #: where |pycrate|_ is not installed.
    realm: 'Union[str, bytes]'

    if TYPE_CHECKING:
        def __init__(self, priority: 'int', weight: 'int', transport_type: 'int', port: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     address: 'IPv6Address', realm: 'Union[str, bytes]') -> 'None': ...


@info_final
class RADIUSAttribute(Data):
    """Data model for a RADIUS attribute (:rfc:`2865#section-5`)."""

    #: Attribute type.
    type: 'int'
    #: Attribute value.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class RADIUS(OptionData):
    """Data model for the OPTION_RADIUS option (:rfc:`7037#section-4`)."""

    #: RADIUS attributes, in the order received.
    attributes: 'tuple[RADIUSAttribute, ...]'

    if TYPE_CHECKING:
        def __init__(self, attributes: 'tuple[RADIUSAttribute, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class AddressSelection(OptionData):
    """Data model for the Address Selection option (:rfc:`7078#section-2`)."""

    #: The six reserved bits before its flags.
    reserved: 'int'
    #: ``A`` flag, Automatic Row Addition.
    a: 'bool'
    #: ``P`` flag, Privacy Preference.
    p: 'bool'
    #: Options encapsulated, its policy table options.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', a: 'bool', p: 'bool', options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class AddressSelectionTable(OptionData):
    """Data model for the Address Selection Policy Table option (:rfc:`7078#section-2`)."""

    #: Label of the policy table row.
    label: 'int'
    #: Precedence of the policy table row.
    precedence: 'int'
    #: Length of the prefix, in bits.
    prefix_len: 'int'
    #: Prefix, zero-filled past the octets of its length.
    prefix: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, label: 'int', precedence: 'int', prefix_len: 'int', prefix: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MPLParameters(OptionData):
    """Data model for the MPL Parameter Configuration option (:rfc:`7774#section-2.1`)."""

    #: ``P`` flag, PROACTIVE_FORWARDING.
    p: 'bool'
    #: The seven reserved bits after it.
    z: 'int'
    #: TUNIT, the unit time of its timer parameters, in milliseconds.
    tunit: 'int'
    #: SE_LIFETIME, SEED_SET_ENTRY_LIFETIME in TUNITs.
    se_lifetime: 'int'
    #: DM_K, DATA_MESSAGE_K.
    dm_k: 'int'
    #: DM_IMIN, DATA_MESSAGE_IMIN in TUNITs.
    dm_imin: 'int'
    #: DM_IMAX, DATA_MESSAGE_IMAX.
    dm_imax: 'int'
    #: DM_T_EXP, DATA_MESSAGE_TIMER_EXPIRATIONS.
    dm_t_exp: 'int'
    #: C_K, CONTROL_MESSAGE_K.
    c_k: 'int'
    #: C_IMIN, CONTROL_MESSAGE_IMIN in TUNITs.
    c_imin: 'int'
    #: C_IMAX, CONTROL_MESSAGE_IMAX.
    c_imax: 'int'
    #: C_T_EXP, CONTROL_MESSAGE_TIMER_EXPIRATIONS.
    c_t_exp: 'int'
    #: MPL Domain Address, or :obj:`None` for a default for every MPL Domain.
    domain_address: 'Optional[IPv6Address]'

    if TYPE_CHECKING:
        def __init__(self, p: 'bool', z: 'int', tunit: 'int', se_lifetime: 'int', dm_k: 'int', dm_imin: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     dm_imax: 'int', dm_t_exp: 'int', c_k: 'int', c_imin: 'int', c_imax: 'int', c_t_exp: 'int',
                     domain_address: 'Optional[IPv6Address]') -> 'None': ...


@info_final
class Prefix64(OptionData):
    """Data model for the OPTION_V6_PREFIX64 option (:rfc:`8115#section-3`)."""

    #: Length of the ASM prefix, in bits.
    asm_length: 'int'
    #: ASM_mPrefix64, the IPv6 multicast prefix of the ASM mode.
    asm_mprefix64: 'IPv6Address'
    #: Length of the SSM prefix, in bits.
    ssm_length: 'int'
    #: SSM_mPrefix64, the IPv6 multicast prefix of the SSM mode.
    ssm_mprefix64: 'IPv6Address'
    #: Length of the unicast prefix, in bits.
    unicast_length: 'int'
    #: uPrefix64, the IPv6 unicast prefix of the multicast sources.
    uprefix64: 'IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, asm_length: 'int', asm_mprefix64: 'IPv6Address', ssm_length: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     ssm_mprefix64: 'IPv6Address', unicast_length: 'int', uprefix64: 'IPv6Address') -> 'None': ...


@info_final
class SZTPRedirect(OptionData):
    """Data model for the DHCPv6 SZTP Redirect option (:rfc:`8572#section-8.2`)."""

    #: URIs of the bootstrap servers, each kept as its octets where they are not
    #: ASCII.
    uris: 'tuple[Union[str, bytes], ...]'

    if TYPE_CHECKING:
        def __init__(self, uris: 'tuple[Union[str, bytes], ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SLAPQuadrant(Data):
    """Data model for a quadrant of the QUAD option (:rfc:`8948#section-4.1`)."""

    #: SLAP quadrant, ``0`` AAI, ``1`` ELI and ``3`` SAI.
    quadrant: 'int'
    #: Its preference, the higher the more preferred.
    preference: 'int'

    if TYPE_CHECKING:
        def __init__(self, quadrant: 'int', preference: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SLAPQuadrants(OptionData):
    """Data model for the QUAD option (:rfc:`8948#section-4.1`)."""

    #: Quadrants, each with its preference.
    quadrants: 'tuple[SLAPQuadrant, ...]'

    if TYPE_CHECKING:
        def __init__(self, quadrants: 'tuple[SLAPQuadrant, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SvcParam(Data):
    """Data model for a service parameter (:rfc:`9460#section-2.2`)."""

    #: SvcParamKey.
    key: 'int'
    #: SvcParamValue, as its octets.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, key: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class EncryptedDNS(OptionData):
    """Data model for the DHCPv6 Encrypted DNS option (:rfc:`9463#section-4.1`)."""

    #: Service priority, the lower the more preferred.
    service_priority: 'int'
    #: Authentication domain name, in presentation form, absolute.
    adn: 'str'
    #: IPv6 addresses of the resolver, or :obj:`None` in the ADN-only mode.
    addresses: 'Optional[tuple[IPv6Address, ...]]'
    #: Service parameters, or :obj:`None` in the ADN-only mode.
    svc_params: 'Optional[tuple[SvcParam, ...]]'

    if TYPE_CHECKING:
        def __init__(self, service_priority: 'int', adn: 'str', addresses: 'Optional[tuple[IPv6Address, ...]]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     svc_params: 'Optional[tuple[SvcParam, ...]]') -> 'None': ...


@info_final
class IALL(OptionData):
    """Data model for the Identity Association for Link-Layer Addresses option
    (:rfc:`8947#section-11.1`)."""

    #: IAID.
    iaid: 'int'
    #: T1, in seconds.
    t1: 'int'
    #: T2, in seconds.
    t2: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, iaid: 'int', t1: 'int', t2: 'int', options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LinkLayerAddresses(OptionData):
    """Data model for the Link-Layer Addresses option (:rfc:`8947#section-11.2`)."""

    #: Link-layer type, a hardware type.
    type: 'Enum_Hardware'
    #: The first link-layer address of the block, as
    #: :attr:`DUID_LLT.address` is.
    address: 'Union[str, bytes]'
    #: Addresses of the block after the first.
    extra_addresses: 'int'
    #: Valid lifetime, in seconds.
    valid_lifetime: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Hardware', address: 'Union[str, bytes]', extra_addresses: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     valid_lifetime: 'int', options: 'tuple[Option, ...]') -> 'None': ...


@info_final
class DistributionManager(OptionData):
    """Data model for an option naming a distribution manager, the Forward and
    Reverse Distribution Manager options (:rfc:`9527#section-4.2`,
    :rfc:`9527#section-4.3`)."""

    #: Supported Transport, its bits as :rfc:`9527#section-4.4` assigns
    #: them.
    transport: 'int'
    #: The distribution manager's domain name, ending in ``.``.
    name: 'str'

    if TYPE_CHECKING:
        def __init__(self, transport: 'int', name: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IASRv6Locator(OptionData):
    """Data model for the Identity Association for SRv6 Locator option
    (:rfc:`10038#section-4.1`)."""

    #: IAID.
    iaid: 'int'
    #: T1, in seconds.
    t1: 'int'
    #: T2, in seconds.
    t2: 'int'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, iaid: 'int', t1: 'int', t2: 'int', options: 'tuple[Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IALocator(OptionData):
    """Data model for the IA Locator option (:rfc:`10038#section-4.2`)."""

    #: Preferred lifetime, in seconds.
    preferred_lifetime: 'int'
    #: Valid lifetime, in seconds.
    valid_lifetime: 'int'
    #: Algorithm, an IGP algorithm type.
    algorithm: 'int'
    #: Reserved bits, which must be zero.
    reserved: 'int'
    #: Locator block length, in bits.
    lb_len: 'int'
    #: Locator node length, in bits.
    ln_len: 'int'
    #: Function length, in bits.
    fun_len: 'int'
    #: Arguments length, in bits.
    arg_len: 'int'
    #: SRv6 locator, zero-filled past the octets of its locator block
    #: and node.
    locator: 'IPv6Address'
    #: Options encapsulated.
    options: 'tuple[Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, preferred_lifetime: 'int', valid_lifetime: 'int', algorithm: 'int', reserved: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     lb_len: 'int', ln_len: 'int', fun_len: 'int', arg_len: 'int', locator: 'IPv6Address',
                     options: 'tuple[Option, ...]') -> 'None': ...
