# -*- coding: utf-8 -*-
"""data model for the Cisco Discovery Protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from pcapkit.const.cdp.tlv_type import TLVType
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['CDP', 'TLV', 'Address', 'Prefix']


@info_final
class Address(Data):
    """Data model for an entry of a CDP Address field."""

    #: Protocol type, ``1`` for NLPID format and ``2`` for 802.2 format.
    protocol_type: 'int'
    #: Protocol.
    protocol: 'bytes'
    #: Address.
    address: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, protocol_type: 'int', protocol: 'bytes', address: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Prefix(Data):
    """Data model for an entry of a CDP IP Prefix field."""

    #: IP network number.
    network: 'IPv4Address'
    #: Network mask, as the count of its leading bits set.
    mask: 'int'

    if TYPE_CHECKING:
        def __init__(self, network: 'IPv4Address', mask: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class TLV(Data):
    """Data model for a CDP type/length/value field."""

    #: Type.
    type: 'TLVType'
    #: Length of the type, length and value fields.
    length: 'int'
    #: Value of the TLV, as the octets of a string, the Address entries, the
    #: Capabilities bits, the IP Prefix entries, or the octets of any other value.
    value: 'bytes | int | tuple[Address, ...] | tuple[Prefix, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'TLVType', length: 'int',  # pylint: disable=redefined-builtin
                     value: 'bytes | int | tuple[Address, ...] | tuple[Prefix, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class CDP(Protocol):
    """Data model for CDP packet."""

    #: Version.
    version: 'int'
    #: Time-to-Live, in seconds.
    ttl: 'int'
    #: Checksum.
    checksum: 'bytes'
    #: Type/length/value fields.
    tlvs: 'tuple[TLV, ...]'
    #: Octets after the last whole type/length/value field.
    trailer: 'bytes'

    if TYPE_CHECKING:
        #: Outcome of verifying the checksum, under ``PCAPKIT_CHECKSUM_VERIFY``.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', ttl: 'int', checksum: 'bytes', tlvs: 'tuple[TLV, ...]',  # pylint: disable=unused-argument,super-init-not-called
                     trailer: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements
