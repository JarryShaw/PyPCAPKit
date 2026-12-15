# -*- coding: utf-8 -*-
"""data models for RADIUS protocol

Each :class:`AttributeValue` subclass is the structure of the value of one or
more data types (:rfc:`8044#section-3`), its fields named as the RFC names them.

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from datetime import datetime
    from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
    from typing import Union

    from pcapkit.const.radius.attribute import Attribute as Enum_Attribute
    from pcapkit.const.radius.code import Code as Enum_Code
    from pcapkit.const.radius.extended_attribute import ExtendedAttribute as Enum_ExtendedAttribute

__all__ = [
    'RADIUS', 'Attribute', 'AttributeValue',
    'Integer', 'Time', 'Text', 'Address', 'IPv6Prefix', 'IPv4Prefix',
    'TLV', 'TLVs', 'VendorSpecific', 'Extended', 'LongExtended', 'ExtendedVendorSpecific',
]


class AttributeValue(Data):
    """Data model for the decoded value of an attribute."""


@info_final
class Attribute(Data):
    """Data model for a RADIUS attribute (:rfc:`2865#section-5`)."""

    #: Type.
    type: 'Enum_Attribute'
    #: Length of the attribute, its Type and Length fields included.
    length: 'int'
    #: Value, decoded by the data type
    #: :attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`
    #: registers for :attr:`type`, or as raw octets where none is registered or
    #: the value breaks its format, and for a value of data type ``string``,
    #: ``concat`` or ``ifid``.
    value: 'Union[AttributeValue, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_Attribute', length: 'int',  # pylint: disable=redefined-builtin
                     value: 'Union[AttributeValue, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RADIUS(Protocol):
    """Data model for RADIUS packets.

    A packet carrying EAP-Message attributes holds ``eap`` too: their values,
    joined in order and parsed as
    :class:`~pcapkit.protocols.link.eap.protocol.EAP` (:rfc:`3579#section-3.1`).
    The octets of an attribute a capture cut ends inside, from its Type on, are
    held as ``remainder``, and octets captured past the Length field as
    ``trailer``.

    """

    #: Code.
    code: 'Enum_Code'
    #: Identifier.
    identifier: 'int'
    #: Length of the packet, the header included.
    length: 'int'
    #: Authenticator.
    authenticator: 'bytes'
    #: Attributes, in the order of the packet.
    attributes: 'tuple[Attribute, ...]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code', identifier: 'int', length: 'int', authenticator: 'bytes',
                     attributes: 'tuple[Attribute, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Integer(AttributeValue):
    """Data model for a value of data type ``integer``, ``enum`` or
    ``integer64`` (:rfc:`8044#section-3.1`, :rfc:`8044#section-3.2`,
    :rfc:`8044#section-3.12`)."""

    #: Unsigned integer; of an ``enum``, the member of its attribute's value
    #: registry where that lists it.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Time(AttributeValue):
    """Data model for a value of data type ``time`` (:rfc:`8044#section-3.3`)."""

    #: Time, as an aware UTC datetime.
    timestamp: 'datetime'

    if TYPE_CHECKING:
        def __init__(self, timestamp: 'datetime') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Text(AttributeValue):
    """Data model for a value of data type ``text`` (:rfc:`8044#section-3.4`)."""

    #: Text, UTF-8 encoded on the wire.
    text: 'str'

    if TYPE_CHECKING:
        def __init__(self, text: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Address(AttributeValue):
    """Data model for a value of data type ``ipv4addr`` or ``ipv6addr``
    (:rfc:`8044#section-3.8`, :rfc:`8044#section-3.9`)."""

    #: Address.
    address: 'Union[IPv4Address, IPv6Address]'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IPv6Prefix(AttributeValue):
    """Data model for a value of data type ``ipv6prefix`` (:rfc:`8044#section-3.10`)."""

    #: Reserved, zero.
    reserved: 'int'
    #: Length of the prefix, in bits.
    prefix_length: 'int'
    #: Prefix.
    prefix: 'IPv6Network'
    #: Octets of the Prefix field, which may hold more than :attr:`prefix_length`
    #: takes.
    prefix_size: 'int'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', prefix_length: 'int', prefix: 'IPv6Network',
                     prefix_size: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IPv4Prefix(AttributeValue):
    """Data model for a value of data type ``ipv4prefix`` (:rfc:`8044#section-3.11`)."""

    #: Reserved, zero.
    reserved: 'int'
    #: Length of the prefix, in bits.
    prefix_length: 'int'
    #: Prefix.
    prefix: 'IPv4Network'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', prefix_length: 'int', prefix: 'IPv4Network') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class TLV(Data):
    """Data model for a TLV of a value of data type ``tlv`` (:rfc:`8044#section-3.13`)."""

    #: TLV-Type, meaningful in the context of the attribute alone.
    type: 'int'
    #: TLV-Length, its TLV-Type and TLV-Length fields included.
    length: 'int'
    #: TLV-Data, whose data type its attribute's specification gives.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class TLVs(AttributeValue):
    """Data model for a value of data type ``tlv`` (:rfc:`8044#section-3.13`)."""

    #: TLVs, in the order of the value.
    tlvs: 'tuple[TLV, ...]'

    if TYPE_CHECKING:
        def __init__(self, tlvs: 'tuple[TLV, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VendorSpecific(AttributeValue):
    """Data model for a value of data type ``vsa`` (:rfc:`8044#section-3.14`)."""

    #: Vendor-Id, the vendor's Private Enterprise Code.
    vendor_id: 'int'
    #: VSA-Data, as undistinguished octets.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, vendor_id: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Extended(AttributeValue):
    """Data model for a value of data type ``extended`` (:rfc:`8044#section-3.15`)."""

    #: ``Type.Extended-Type``, as an int where no extended space holds it.
    extended_type: 'Union[Enum_ExtendedAttribute, int]'
    #: Ext-Data, decoded by the data type
    #: :attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`
    #: registers for :attr:`extended_type`, or as raw octets, as
    #: :attr:`Attribute.value` is.
    data: 'Union[AttributeValue, bytes]'

    if TYPE_CHECKING:
        def __init__(self, extended_type: 'Union[Enum_ExtendedAttribute, int]',
                     data: 'Union[AttributeValue, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LongExtended(AttributeValue):
    """Data model for a value of data type ``long-extended`` (:rfc:`8044#section-3.16`)."""

    #: ``Type.Extended-Type``, as :attr:`Extended.extended_type` is.
    extended_type: 'Union[Enum_ExtendedAttribute, int]'
    #: M (More) flag, set on each fragment of a value but the last.
    more: 'bool'
    #: T (Truncation) flag.
    truncation: 'bool'
    #: Reserved bits.
    reserved: 'int'
    #: Ext-Data, as :attr:`Extended.data` is; a fragment's as raw octets, since
    #: only the reassembled value has a format (:rfc:`6929#section-2.2`).
    data: 'Union[AttributeValue, bytes]'

    if TYPE_CHECKING:
        def __init__(self, extended_type: 'Union[Enum_ExtendedAttribute, int]', more: 'bool',
                     truncation: 'bool', reserved: 'int', data: 'Union[AttributeValue, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ExtendedVendorSpecific(AttributeValue):
    """Data model for a value of data type ``evs`` (:rfc:`8044#section-3.17`)."""

    #: Vendor-Id, the vendor's Private Enterprise Code.
    vendor_id: 'int'
    #: Vendor-Type, assigned by the vendor.
    vendor_type: 'int'
    #: EVS-Data, as undistinguished octets.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, vendor_id: 'int', vendor_type: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
