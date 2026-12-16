# -*- coding: utf-8 -*-
"""data models for RIPv2 protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from pcapkit.const.rip.address_family import AddressFamily
    from pcapkit.const.rip.authentication import Authentication
    from pcapkit.const.rip.command import Command
    from pcapkit.protocols.application.rip.data import Trigger, Update, UpdateRequest

__all__ = [
    'RIPv2', 'Entry', 'OtherEntry',
    'PasswordAuthentication', 'CryptographicAuthentication', 'OtherAuthentication', 'AuthenticationTrailer',
]


@info_final
class Entry(Data):
    """Data model for a RIPv2 route entry of the IP or the Unspecified family
    (:rfc:`2453#section-4`)."""

    #: Address Family Identifier.
    afi: 'AddressFamily'
    #: Route Tag.
    route_tag: 'int'
    #: IPv4 address.
    address: 'IPv4Address'
    #: Subnet Mask.
    mask: 'IPv4Address'
    #: Next Hop.
    next_hop: 'IPv4Address'
    #: Metric.
    metric: 'int'

    if TYPE_CHECKING:
        def __init__(self, afi: 'AddressFamily', route_tag: 'int', address: 'IPv4Address', mask: 'IPv4Address',
                     next_hop: 'IPv4Address', metric: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class OtherEntry(Data):
    """Data model for a RIPv2 entry of another family, which a router skips
    (:rfc:`2453#section-3.9.2`)."""

    #: Address Family Identifier.
    afi: 'AddressFamily'
    #: The 18 octets after it, as captured.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, afi: 'AddressFamily', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PasswordAuthentication(Data):
    """Data model for an authentication entry of a password (:rfc:`2453#section-4.1`)."""

    #: Authentication Type, ``2``.
    type: 'Authentication'
    #: Password, 16 octets.
    password: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Authentication', password: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class CryptographicAuthentication(Data):
    """Data model for an authentication entry of cryptographic authentication
    (:rfc:`4822#section-2.1`)."""

    #: Authentication Type, ``3``.
    type: 'Authentication'
    #: RIPv2 Packet Length, the octets of the message before its trailer.
    packet_length: 'int'
    #: Key ID.
    key_id: 'int'
    #: Auth Data Len, the octets of the trailer's Authentication Data.
    auth_data_len: 'int'
    #: Sequence Number.
    sequence: 'int'
    #: Must be zero, 8 octets.
    reserved: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Authentication', packet_length: 'int', key_id: 'int', auth_data_len: 'int',  # pylint: disable=redefined-builtin
                     sequence: 'int', reserved: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class OtherAuthentication(Data):
    """Data model for an authentication entry of another type."""

    #: Authentication Type.
    type: 'Authentication'
    #: The 16 octets after it, as captured.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Authentication', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class AuthenticationTrailer(Data):
    """Data model for the authentication trailer cryptographic authentication
    appends (:rfc:`4822#section-2.1`)."""

    #: Address Family Identifier, ``0xFFFF``.
    afi: 'AddressFamily'
    #: Authentication Type, ``1``.
    type: 'Authentication'
    #: Authentication Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, afi: 'AddressFamily', type: 'Authentication', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class RIPv2(Protocol):
    """Data model for a RIPv2 message (:rfc:`2453#section-4`)."""

    #: Command.
    command: 'Command'
    #: Version, ``2``.
    version: 'int'
    #: Must be zero, the two octets after the Version.
    reserved: 'int'
    #: Entries, the authentication entry left out.
    entries: 'tuple[Entry | OtherEntry, ...]'

    if TYPE_CHECKING:
        #: The header of a Triggered Request, Response or Acknowledgement, present
        #: only where read (:rfc:`1582` Section 3).
        trigger: 'Trigger'
        #: The header of an Update Request, present only for one (:rfc:`2091`
        #: Section 5.1).
        update_request: 'UpdateRequest'
        #: The header of an Update Response or Update Acknowledge, present only for
        #: those (:rfc:`2091` Section 5.1).
        update: 'Update'
        #: The authentication entry, present only where the first entry is one
        #: (:rfc:`2453#section-4.1`).
        auth: 'PasswordAuthentication | CryptographicAuthentication | OtherAuthentication'
        #: The authentication trailer, present only under cryptographic
        #: authentication (:rfc:`4822#section-2.1`).
        auth_trailer: 'AuthenticationTrailer'

        def __init__(self, command: 'Command', version: 'int', reserved: 'int',
                     entries: 'tuple[Entry | OtherEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
