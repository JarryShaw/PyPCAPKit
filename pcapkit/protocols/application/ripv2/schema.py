# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for RIPv2 protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.rip.address_family import AddressFamily as Enum_AddressFamily
from pcapkit.const.rip.authentication import Authentication as Enum_Authentication
from pcapkit.const.rip.command import Command as Enum_Command
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.ipaddress import IPv4AddressField
from pcapkit.corekit.fields.misc import (ConditionalField, ForwardMatchField, PayloadField,
                                         SchemaField)
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.rip.const import (RIP_COMMANDS, RIP_ENTRY_COMMANDS,
                                                     RIP_ENTRY_LENGTH, RIP_EXTENSION_LENGTH,
                                                     RIP_HEADER_LENGTH, RIP_TRIGGER_COMMANDS,
                                                     RIP_TRIGGERED_REQUEST, RIP_UPDATE_COMMANDS,
                                                     RIP_UPDATE_REQUEST)
from pcapkit.protocols.application.rip.schema import (Trigger, Update, UpdateRequest,
                                                      rip_entries_length, rip_route)
from pcapkit.protocols.application.ripv2.const import (RIPV2_AUTHENTICATION_LENGTH,
                                                       RIPV2_CRYPTOGRAPHIC, RIPV2_PASSWORD,
                                                       RIPV2_PROBE_LENGTH,
                                                       RIPV2_TRAILER_HEADER_LENGTH)
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['RIPv2', 'Entry', 'Authentication', 'AuthenticationTrailer']

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase


def ripv2_extension(pkt: 'dict[str, Any]') -> 'int':
    """Octets of the header a triggered or update message adds to the one read.

    Args:
        pkt: Packet data.

    Returns:
        :data:`~pcapkit.protocols.application.rip.const.RIP_EXTENSION_LENGTH`
        where one of those headers was read, ``0`` otherwise.

    """
    present = any(isinstance(pkt.get(name), Schema) for name in ('trigger', 'update_request', 'update'))
    return RIP_EXTENSION_LENGTH if present else 0


def ripv2_trigger(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for :attr:`RIPv2.trigger`.

    A Triggered Response and a Triggered Acknowledgement carry it, and a
    Triggered Request should too, as zeros (:rfc:`1582` Section 4), so one is
    read where octets follow its header and do not open an authentication entry;
    fewer than four are the header cut. On the packing path ``'trigger'`` is
    already in ``pkt``.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`RIPv2.trigger` is unpacked or packed.

    """
    if 'trigger' in pkt:
        return pkt['trigger'] is not None
    if pkt['command'] in RIP_TRIGGER_COMMANDS:
        return True
    probe = pkt['probe']  # type: bytes
    return pkt['command'] == RIP_TRIGGERED_REQUEST and bool(probe) and not b'\xff\xff'.startswith(probe[:2])


def ripv2_auth(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for :attr:`RIPv2.auth`: whether the first entry, after the
    headers, is an authentication entry, its Address Family Identifier ``0xFFFF``
    (:rfc:`2453#section-4.1`), or one cut after an octet of it, as
    :func:`ripv2_trigger` takes it. On the packing path ``'auth'`` is already in
    ``pkt``.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`RIPv2.auth` is unpacked or packed; never for a command
        with no format.

    """
    if 'auth' in pkt:
        return pkt['auth'] is not None
    if pkt['command'] not in RIP_COMMANDS:
        return False
    offset = ripv2_extension(pkt)
    probe = pkt['probe'][offset:offset + 2]  # type: bytes
    return bool(probe) and b'\xff\xff'.startswith(probe)


def ripv2_crypto(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the authentication entry read is cryptographic authentication.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`RIPv2.auth` was read with Authentication Type ``3``
        (:rfc:`4822#section-2.1`).

    """
    auth = pkt.get('auth')
    return isinstance(auth, Authentication) and auth.type == RIPV2_CRYPTOGRAPHIC


def ripv2_entries_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`RIPv2.entries`.

    Args:
        pkt: Packet data.

    Returns:
        Under cryptographic authentication, for a command carrying entries, the
        octets between the authentication entry and the RIPv2 Packet Length it
        gives, where those are a whole number of entries (:rfc:`4822#section-2.1`);
        otherwise as :func:`~pcapkit.protocols.application.rip.schema.rip_entries_length`
        gives them, which :meth:`RIPv2.read
        <pcapkit.protocols.application.ripv2.protocol.RIPv2.read>` refuses where
        the Packet Length gives others.

    """
    if ripv2_crypto(pkt) and pkt['command'] in RIP_ENTRY_COMMANDS:
        size = pkt['auth'].packet_length - RIP_HEADER_LENGTH - ripv2_extension(pkt) - RIP_ENTRY_LENGTH
        if size >= 0 and size % RIP_ENTRY_LENGTH == 0:
            return size
    return rip_entries_length(pkt)


def ripv2_trailer_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`RIPv2.auth_trailer`: the octets left, and at least its header's.

    A capture cut before the trailer's Authentication Data then ends inside the
    field, which the short read records, and not inside its nested schema, which
    is not told that the data ended (:issue:`2880`).

    Args:
        pkt: Packet data.

    Returns:
        The octets left, or the trailer's 4-octet header where fewer are left.

    """
    return max(pkt['__length__'], RIPV2_TRAILER_HEADER_LENGTH)


def ripv2_trailer(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for :attr:`RIPv2.auth_trailer`, which cryptographic
    authentication appends (:rfc:`4822#section-2.1`). On the packing path
    ``'auth_trailer'`` is already in ``pkt``.

    Args:
        pkt: Packet data.

    Returns:
        Whether :attr:`RIPv2.auth_trailer` is unpacked or packed.

    """
    if 'auth_trailer' in pkt:
        return pkt['auth_trailer'] is not None
    return ripv2_crypto(pkt)


@schema_final
class Entry(Schema):
    """Header schema for a RIPv2 route entry, 20 octets (:rfc:`2453#section-4`).

    An entry of a family other than IP and Unspecified holds its 18 octets after
    the Address Family Identifier as captured.

    """

    #: Address Family Identifier.
    afi: 'Enum_AddressFamily' = EnumField(length=2, namespace=Enum_AddressFamily)
    #: Route Tag.
    route_tag: 'int' = ConditionalField(UInt16Field(), rip_route)
    #: IPv4 address.
    address: 'IPv4Address' = ConditionalField(IPv4AddressField(), rip_route)
    #: Subnet Mask.
    mask: 'IPv4Address' = ConditionalField(IPv4AddressField(), rip_route)
    #: Next Hop.
    next_hop: 'IPv4Address' = ConditionalField(IPv4AddressField(), rip_route)
    #: Metric.
    metric: 'int' = ConditionalField(UInt32Field(), rip_route)
    #: The octets after the Address Family Identifier of another family.
    value: 'bytes' = ConditionalField(BytesField(length=RIP_ENTRY_LENGTH - 2),
                                      lambda pkt: not rip_route(pkt))

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AddressFamily | int', route_tag: 'Optional[int]' = None,
                     address: 'Optional[IPv4Address | bytes | str | int]' = None,
                     mask: 'Optional[IPv4Address | bytes | str | int]' = None,
                     next_hop: 'Optional[IPv4Address | bytes | str | int]' = None,
                     metric: 'Optional[int]' = None, value: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class Authentication(Schema):
    """Header schema for a RIPv2 authentication entry, 20 octets: a password
    (:rfc:`2453#section-4.1`), cryptographic authentication
    (:rfc:`4822#section-2.1`), or the 16 octets of another type, as captured.

    """

    #: Address Family Identifier, ``0xFFFF``.
    afi: 'int' = UInt16Field()
    #: Authentication Type.
    type: 'Enum_Authentication' = EnumField(length=2, namespace=Enum_Authentication)
    #: Password.
    password: 'bytes' = ConditionalField(BytesField(length=RIPV2_AUTHENTICATION_LENGTH),
                                         lambda pkt: pkt['type'] == RIPV2_PASSWORD)
    #: RIPv2 Packet Length.
    packet_length: 'int' = ConditionalField(UInt16Field(), lambda pkt: pkt['type'] == RIPV2_CRYPTOGRAPHIC)
    #: Key ID.
    key_id: 'int' = ConditionalField(UInt8Field(), lambda pkt: pkt['type'] == RIPV2_CRYPTOGRAPHIC)
    #: Auth Data Len.
    auth_data_len: 'int' = ConditionalField(UInt8Field(), lambda pkt: pkt['type'] == RIPV2_CRYPTOGRAPHIC)
    #: Sequence Number.
    sequence: 'int' = ConditionalField(UInt32Field(), lambda pkt: pkt['type'] == RIPV2_CRYPTOGRAPHIC)
    #: Must be zero.
    reserved: 'bytes' = ConditionalField(BytesField(length=8), lambda pkt: pkt['type'] == RIPV2_CRYPTOGRAPHIC)
    #: The 16 octets after the Authentication Type of another type.
    value: 'bytes' = ConditionalField(BytesField(length=RIPV2_AUTHENTICATION_LENGTH),
                                      lambda pkt: pkt['type'] not in (RIPV2_PASSWORD, RIPV2_CRYPTOGRAPHIC))

    if TYPE_CHECKING:
        def __init__(self, afi: 'int', type: 'Enum_Authentication | int', password: 'Optional[bytes]' = None,
                     packet_length: 'Optional[int]' = None, key_id: 'Optional[int]' = None,
                     auth_data_len: 'Optional[int]' = None, sequence: 'Optional[int]' = None,
                     reserved: 'Optional[bytes]' = None, value: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class AuthenticationTrailer(Schema):
    """Header schema for the authentication trailer cryptographic authentication
    appends (:rfc:`4822#section-2.1`).

    """

    #: Address Family Identifier, ``0xFFFF``.
    afi: 'Enum_AddressFamily' = EnumField(length=2, namespace=Enum_AddressFamily)
    #: Authentication Type, ``1``.
    type: 'Enum_Authentication' = EnumField(length=2, namespace=Enum_Authentication)
    #: Authentication Data, the octets left; packed as given.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'] if 'data' in pkt
                               else max(pkt['__length__'], 0))

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AddressFamily | int', type: 'Enum_Authentication | int',
                     data: 'bytes') -> 'None': ...


@schema_final
class RIPv2(Schema):
    """Header schema for a RIPv2 message (:rfc:`2453#section-4`), with the headers
    a triggered message of :rfc:`1582` Section 3 and an update message of :rfc:`2091`
    Section 5 add, its authentication entry (:rfc:`2453#section-4.1`) and the
    trailer of cryptographic authentication (:rfc:`4822#section-2.1`).

    """

    #: Command.
    command: 'Enum_Command' = EnumField(length=1, namespace=Enum_Command)
    #: Version.
    version: 'int' = UInt8Field()
    #: Must be zero.
    reserved: 'int' = UInt16Field()
    #: The octets after the header, looked ahead to find what follows it.
    probe: 'bytes' = ForwardMatchField(
        BytesField(length=lambda pkt: min(RIPV2_PROBE_LENGTH, max(pkt['__length__'], 0))),
    )
    #: The header of a Triggered Request, Response or Acknowledgement.
    trigger: 'Trigger' = ConditionalField(SchemaField(length=RIP_EXTENSION_LENGTH, schema=Trigger), ripv2_trigger)
    #: The header of an Update Request.
    update_request: 'UpdateRequest' = ConditionalField(
        SchemaField(length=RIP_EXTENSION_LENGTH, schema=UpdateRequest),
        lambda pkt: pkt['command'] == RIP_UPDATE_REQUEST,
    )
    #: The header of an Update Response or Update Acknowledge.
    update: 'Update' = ConditionalField(
        SchemaField(length=RIP_EXTENSION_LENGTH, schema=Update),
        lambda pkt: pkt['command'] in RIP_UPDATE_COMMANDS,
    )
    #: Authentication entry.
    auth: 'Authentication' = ConditionalField(SchemaField(length=RIP_ENTRY_LENGTH, schema=Authentication),
                                              ripv2_auth)
    #: Entries.
    entries: 'list[Entry]' = ListField(length=ripv2_entries_length,
                                       item_type=SchemaField(length=RIP_ENTRY_LENGTH, schema=Entry))
    # NOTE: Not an Extent: no Length bounds a message, which ends in an optional block (RFC 4822 s2.1) (#4323).
    #: Authentication trailer.
    auth_trailer: 'AuthenticationTrailer' = ConditionalField(
        SchemaField(length=ripv2_trailer_length, schema=AuthenticationTrailer),
        ripv2_trailer,
    )
    #: Octets past the message its command gives.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, command: 'Enum_Command | int', version: 'int', reserved: 'int',
                     trigger: 'Optional[Trigger]', update_request: 'Optional[UpdateRequest]',
                     update: 'Optional[Update]', auth: 'Optional[Authentication]', entries: 'list[Entry]',
                     auth_trailer: 'Optional[AuthenticationTrailer]',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...
