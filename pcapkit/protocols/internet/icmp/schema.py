# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for the ICMP Extension Structure

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.icmp.card_option_type import CARDOptionType as Enum_CARDOptionType
from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as Enum_CXTPMessageType
from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
from pcapkit.const.icmp.fmipv4_address_code import FMIPv4AddressCode as Enum_FMIPv4AddressCode
from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as Enum_FMIPv4OptionType
from pcapkit.const.mh.lla_code import LLACode as Enum_LLACode
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.ipaddress import IPv4AddressField
from pcapkit.corekit.fields.misc import ConditionalField, SchemaField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final

__all__ = [
    'Extension',

    'ExtensionObject', 'UnknownObject', 'MPLSLabelStackObject', 'InterfaceInformationObject',
    'NodeIdentificationObject', 'InterfaceIdentificationObject', 'ExtendedInformationObject', 'ReflectAllObject',

    'LabelStackEntry',

    'CARDOption', 'UnknownCARDOption', 'CARDSignatureOption', 'CARDRequestOption', 'CARDReplyOption',
    'CARDSubOption',
    'CXTPMessage', 'UnknownCXTPMessage', 'CTARMessage', 'CTAAMessage', 'ContextDataBlock', 'ContextStatus',
    'RtSolPrMessage', 'PrRtAdvMessage', 'HIMessage', 'HAckMessage',
    'FMIPv4Option', 'UnknownFMIPv4Option', 'FMIPv4LinkLayerAddressOption', 'FMIPv4NewIPv4AddressOption',
    'FMIPv4NewRouterPrefixInformationOption',
]

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any, Optional

    from typing_extensions import TypedDict

    class ExtensionVersion(TypedDict):
        """Version and reserved bits of the Extension Header."""

        #: ICMP extension version number.
        version: int
        #: Reserved.
        reserved: int

    class CARDRequestFlags(TypedDict):
        """Version and flags of a CARD Request option."""

        #: Version.
        version: int
        #: Piggybacking capability.
        p: int
        #: Capabilities of interest.
        c: int
        #: No reverse address translation.
        a: int
        #: All certificates.
        t: int
        #: Reserved.
        reserved: int

    class CARDReplyFlags(TypedDict):
        """Version and flags of a CARD Reply option."""

        #: Version.
        version: int
        #: Piggybacking capability.
        p: int
        #: Unsolicited reply.
        u: int
        #: Last message of a reply.
        l: int
        #: Reserved.
        reserved: int

    class CXTPHeader(TypedDict):
        """First two octets of a CXTP message."""

        #: Version.
        version: int
        #: Message type.
        type: int
        #: IPv4 addresses, rather than IPv6.
        v: int
        #: The other bits, a CTAR's A flag and reserved bits or a CTAA's reserved bits.
        flags: int

    class ContextDataBlockFlags(TypedDict):
        """Presence vector flag and reserved bits of a Context Data Block."""

        #: Presence vector present.
        p: int
        #: Reserved.
        reserved: int

    class HIFlags(TypedDict):
        """Flags and reserved bits of an HI message."""

        #: Assigned address configuration.
        s: int
        #: Buffer.
        u: int
        #: Reserved.
        reserved: int

    class LabelStackEntryBits(TypedDict):
        """Fields of an MPLS label stack entry."""

        #: Label.
        label: int
        #: Experimental use.
        exp: int
        #: Bottom of stack.
        s: int
        #: Time to live.
        ttl: int


def _address_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets of the address an IP Address Sub-Object's AFI gives (:rfc:`5837#section-4.2`).

    Args:
        pkt: Packet data.

    Returns:
        Four for IPv4 and sixteen for IPv6; none for any other AFI, which its
        reader refuses.

    """
    afi = pkt['afi']
    return 4 if afi == 1 else 16 if afi == 2 else 0


def _cxtp_address_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets of an address of a CXTP message, as its V flag gives them (:rfc:`4067#section-2.5`).

    Args:
        pkt: Packet data.

    Returns:
        Four for IPv4 and sixteen for IPv6.

    """
    return 4 if pkt['header']['v'] else 16


@schema_final
class Extension(Schema):
    """Header schema for the ICMP Extension Structure (:rfc:`4884#section-7`).

    .. versionadded:: 1.13.0

    """

    #: Version and reserved bits.
    version: 'ExtensionVersion' = BitField(length=2, namespace={
        'version': (0, 4),
        'reserved': (4, 12),
    })
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Extension objects, each read by the :class:`ExtensionObject` its
    #: Class-Num registers.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, version: 'ExtensionVersion', checksum: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


class ExtensionObject(EnumSchema[Enum_ExtensionClass]):
    """Header schema for an ICMP extension object (:rfc:`4884#section-8`), by Class-Num.

    .. versionadded:: 1.13.0

    """

    __default__ = lambda: UnknownObject

    #: Length of the object, in octets, object header included.
    length: 'int' = UInt16Field()
    #: Object class.
    class_num: 'Enum_ExtensionClass' = EnumField(length=1, namespace=Enum_ExtensionClass)
    #: Object sub-type.
    c_type: 'int' = UInt8Field()


@schema_final
class UnknownObject(ExtensionObject):
    """Header schema for an extension object not decoded.

    .. versionadded:: 1.13.0

    """

    #: Object payload.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class LabelStackEntry(Schema):
    """Header schema for an MPLS label stack entry (:rfc:`4950#section-5`).

    .. versionadded:: 1.13.0

    """

    #: Label, Exp, S and TTL.
    entry: 'LabelStackEntryBits' = BitField(length=4, namespace={
        'label': (0, 20),
        'exp': (20, 3),
        's': (23, 1),
        'ttl': (24, 8),
    })

    if TYPE_CHECKING:
        def __init__(self, entry: 'LabelStackEntryBits') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class MPLSLabelStackObject(ExtensionObject, code=Enum_ExtensionClass.MPLS_Label_Stack_Class):
    """Header schema for the MPLS Label Stack object (:rfc:`4950#section-5`).

    .. versionadded:: 1.13.0

    """

    #: Label stack entries.
    entries: 'list[LabelStackEntry]' = ListField(
        length=lambda pkt: pkt['__length__'] // 4 * 4,
        item_type=SchemaField(length=4, schema=LabelStackEntry),
    )
    #: Octets past the last whole entry.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int',  # pylint: disable=super-init-not-called,unused-argument
                     entries: 'list[LabelStackEntry]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class InterfaceInformationObject(ExtensionObject, code=[Enum_ExtensionClass.Interface_Information_Object,
                                                       Enum_ExtensionClass.Extended_Interface_Information_Object]):
    """Header schema for the Interface Information Object (:rfc:`5837#section-4`) and the
    Extended Interface Information Object (draft-mitchell-intarea-rfc5837bis-02 section 5).

    Bits 4 to 7 of the C-Type say which pieces follow, in this order.

    .. versionadded:: 1.13.0

    """

    #: ifIndex.
    if_index: 'Optional[int]' = ConditionalField(UInt32Field(), lambda pkt: pkt['c_type'] & 0x08)
    #: Address family identifier of the IP Address Sub-Object.
    afi: 'Optional[int]' = ConditionalField(UInt16Field(), lambda pkt: pkt['c_type'] & 0x04)
    #: Reserved octets of the IP Address Sub-Object.
    afi_reserved: 'Optional[bytes]' = ConditionalField(BytesField(length=2), lambda pkt: pkt['c_type'] & 0x04)
    #: IP address of the IP Address Sub-Object.
    address: 'Optional[bytes]' = ConditionalField(BytesField(length=_address_length),
                                                  lambda pkt: pkt['c_type'] & 0x04)
    #: Length of the Interface Name Sub-Object.
    name_length: 'Optional[int]' = ConditionalField(UInt8Field(), lambda pkt: pkt['c_type'] & 0x02)
    #: Name octets of the Interface Name Sub-Object.
    name: 'Optional[bytes]' = ConditionalField(BytesField(length=lambda pkt: max(pkt['name_length'] - 1, 0)),
                                               lambda pkt: pkt['c_type'] & 0x02)
    #: MTU.
    mtu: 'Optional[int]' = ConditionalField(UInt32Field(), lambda pkt: pkt['c_type'] & 0x01)
    #: Octets after the pieces present.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', if_index: 'Optional[int]',  # pylint: disable=super-init-not-called,unused-argument
                     afi: 'Optional[int]', afi_reserved: 'Optional[bytes]', address: 'Optional[bytes]',  # pylint: disable=unused-argument
                     name_length: 'Optional[int]', name: 'Optional[bytes]', mtu: 'Optional[int]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class NodeIdentificationObject(ExtensionObject, code=Enum_ExtensionClass.Node_Identification_Object):
    """Header schema for the Node Identification Object (draft-fenner-intarea-extended-icmp-hostid-01 section 3).

    Bits 5 and 6 of the C-Type say which pieces follow, in this order.

    .. versionadded:: 1.13.0

    """

    #: Address family identifier of the Node IP Address Sub-Object.
    afi: 'Optional[int]' = ConditionalField(UInt16Field(), lambda pkt: pkt['c_type'] & 0x04)
    #: Reserved octets of the Node IP Address Sub-Object.
    afi_reserved: 'Optional[bytes]' = ConditionalField(BytesField(length=2), lambda pkt: pkt['c_type'] & 0x04)
    #: IP address of the Node IP Address Sub-Object.
    address: 'Optional[bytes]' = ConditionalField(BytesField(length=_address_length),
                                                  lambda pkt: pkt['c_type'] & 0x04)
    #: Length of the Node Name Sub-Object.
    name_length: 'Optional[int]' = ConditionalField(UInt8Field(), lambda pkt: pkt['c_type'] & 0x02)
    #: Name octets of the Node Name Sub-Object.
    name: 'Optional[bytes]' = ConditionalField(BytesField(length=lambda pkt: max(pkt['name_length'] - 1, 0)),
                                               lambda pkt: pkt['c_type'] & 0x02)
    #: Octets after the pieces present.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', afi: 'Optional[int]',  # pylint: disable=super-init-not-called,unused-argument
                     afi_reserved: 'Optional[bytes]', address: 'Optional[bytes]', name_length: 'Optional[int]',  # pylint: disable=unused-argument
                     name: 'Optional[bytes]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class InterfaceIdentificationObject(ExtensionObject, code=Enum_ExtensionClass.Interface_Identification_Object):
    """Header schema for the Interface Identification Object (:rfc:`8335#section-2.1`).

    Its C-Type says how it identifies the interface: by name (1), by index (2)
    or by address (3).

    .. versionadded:: 1.13.0

    """

    #: Interface name, with its padding.
    name: 'Optional[bytes]' = ConditionalField(BytesField(length=lambda pkt: pkt['__length__']),
                                               lambda pkt: pkt['c_type'] == 1)
    #: if-index.
    if_index: 'Optional[int]' = ConditionalField(UInt32Field(), lambda pkt: pkt['c_type'] == 2)
    #: Address family identifier.
    afi: 'Optional[int]' = ConditionalField(UInt16Field(), lambda pkt: pkt['c_type'] == 3)
    #: Number of significant octets of :attr:`address`.
    address_length: 'Optional[int]' = ConditionalField(UInt8Field(), lambda pkt: pkt['c_type'] == 3)
    #: Reserved.
    reserved: 'Optional[int]' = ConditionalField(UInt8Field(), lambda pkt: pkt['c_type'] == 3)
    #: Address, with its padding.
    address: 'Optional[bytes]' = ConditionalField(BytesField(length=lambda pkt: pkt['__length__']),
                                                  lambda pkt: pkt['c_type'] == 3)
    #: Octets past what the C-Type lays out.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', name: 'Optional[bytes]',  # pylint: disable=super-init-not-called,unused-argument
                     if_index: 'Optional[int]', afi: 'Optional[int]', address_length: 'Optional[int]',  # pylint: disable=unused-argument
                     reserved: 'Optional[int]', address: 'Optional[bytes]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class ExtendedInformationObject(ExtensionObject, code=Enum_ExtensionClass.Extended_Information):
    """Header schema for the Extended Information Object (:rfc:`8883#section-3.1`).

    .. versionadded:: 1.13.0

    """

    #: Pointer, of the Pointer sub-type (C-Type 1).
    pointer: 'Optional[int]' = ConditionalField(UInt32Field(), lambda pkt: pkt['c_type'] == 1)
    #: Octets past what the C-Type lays out.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int',  # pylint: disable=super-init-not-called,unused-argument
                     pointer: 'Optional[int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class ReflectAllObject(ExtensionObject, code=Enum_ExtensionClass.Reflect_All):
    """Header schema for the Reflect All Object (draft-ietf-6man-icmpv6-reflection-19 section 5).

    .. versionadded:: 1.13.0

    """

    #: Object payload.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


class CARDOption(EnumSchema[Enum_CARDOptionType]):
    """Header schema for a CARD option (:rfc:`4066#section-5.1.2`), by type.

    .. versionadded:: 1.13.0

    """

    __default__ = lambda: UnknownCARDOption

    #: Option type.
    type: 'Enum_CARDOptionType' = EnumField(length=1, namespace=Enum_CARDOptionType)
    #: Length of the option, in units of 8 octets, type and length included.
    length: 'int' = UInt8Field()


@schema_final
class UnknownCARDOption(CARDOption):
    """Header schema for a CARD option not decoded.

    .. versionadded:: 1.13.0

    """

    #: Option data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class CARDSignatureOption(CARDOption, code=Enum_CARDOptionType.CARD_MN_AR_signature_option):
    """Header schema for the CARD MN-AR signature option (:rfc:`4066#section-6.3`), laid
    out as SEND's RSA Signature option (:rfc:`3971#section-5.2`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int' = UInt16Field()
    #: Key Hash.
    key_hash: 'bytes' = BytesField(length=16)
    #: Digital Signature, with its padding.
    signature: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', reserved: 'int',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     key_hash: 'bytes', signature: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class CARDRequestOption(CARDOption, code=Enum_CARDOptionType.CARD_Request_option):
    """Header schema for the CARD Request option (:rfc:`4066#section-5.1.2.1`).

    .. versionadded:: 1.13.0

    """

    #: Version and flags.
    flags: 'CARDRequestFlags' = BitField(length=2, namespace={
        'version': (0, 3),
        'p': (3, 1),
        'c': (4, 1),
        'a': (5, 1),
        't': (6, 1),
        'reserved': (7, 9),
    })
    #: Sequence number.
    sequence: 'int' = UInt32Field()
    #: Sub-options.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', flags: 'CARDRequestFlags',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     sequence: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class CARDReplyOption(CARDOption, code=Enum_CARDOptionType.CARD_Reply_option):
    """Header schema for the CARD Reply option (:rfc:`4066#section-5.1.2.2`).

    .. versionadded:: 1.13.0

    """

    #: Version and flags.
    flags: 'CARDReplyFlags' = BitField(length=2, namespace={
        'version': (0, 3),
        'p': (3, 1),
        'u': (4, 1),
        'l': (5, 1),
        'reserved': (6, 10),
    })
    #: Sequence number.
    sequence: 'int' = UInt32Field()
    #: Sub-options.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', flags: 'CARDReplyFlags',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     sequence: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class CARDSubOption(Schema):
    """Header schema for a CARD sub-option (:rfc:`4066#section-5.1.3`).

    .. versionadded:: 1.13.0

    """

    #: Sub-option type.
    type: 'int' = UInt8Field()
    #: Length of the sub-option, in units of 8 octets, type and length included.
    length: 'int' = UInt8Field()
    #: Sub-option data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


class CXTPMessage(EnumSchema[Enum_CXTPMessageType]):
    """Header schema for a CXTP message (:rfc:`4067#section-2.5`), by message type.

    .. versionadded:: 1.13.0

    """

    __default__ = lambda: UnknownCXTPMessage

    #: Version, message type, V flag and the other bits.
    header: 'CXTPHeader' = BitField(length=2, namespace={
        'version': (0, 3),
        'type': (3, 5),
        'v': (8, 1),
        'flags': (9, 7),
    })
    #: Message length, in octets.
    length: 'int' = UInt16Field()


@schema_final
class UnknownCXTPMessage(CXTPMessage):
    """Header schema for a CXTP message not decoded.

    .. versionadded:: 1.13.0

    """

    #: Message body.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, header: 'CXTPHeader', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class CTARMessage(CXTPMessage, code=Enum_CXTPMessageType.CTAR):
    """Header schema for the Context Transfer Activate Request message (:rfc:`4067#section-2.5.1`).

    .. versionadded:: 1.13.0

    """

    #: MN's previous IP address.
    previous_address: 'bytes' = BytesField(length=_cxtp_address_length)
    #: Previous or new AR IP address.
    ar_address: 'bytes' = BytesField(length=_cxtp_address_length)
    #: Sequence number.
    sequence: 'int' = UInt32Field()
    #: MN authorization token.
    token: 'bytes' = BytesField(length=4)
    #: Requested context data blocks.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, header: 'CXTPHeader', length: 'int', previous_address: 'bytes', ar_address: 'bytes',  # pylint: disable=super-init-not-called,unused-argument
                     sequence: 'int', token: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class CTAAMessage(CXTPMessage, code=Enum_CXTPMessageType.CTAA):
    """Header schema for the Context Transfer Activate Acknowledge message (:rfc:`4067#section-2.5.2`).

    .. versionadded:: 1.13.0

    """

    #: MN's previous IP address.
    previous_address: 'bytes' = BytesField(length=_cxtp_address_length)
    #: FPTs and their status codes.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, header: 'CXTPHeader', length: 'int', previous_address: 'bytes',  # pylint: disable=super-init-not-called,unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class ContextDataBlock(Schema):
    """Header schema for a Context Data Block (:rfc:`4067#section-2.4`).

    .. versionadded:: 1.13.0

    """

    #: Feature profile type.
    fpt: 'int' = UInt16Field()
    #: Length of the block, in units of 8 octets, its first four octets included.
    length: 'int' = UInt8Field()
    #: Presence vector flag and reserved bits.
    flags: 'ContextDataBlockFlags' = BitField(length=1, namespace={
        'p': (0, 1),
        'reserved': (1, 7),
    })
    #: Presence vector.
    presence_vector: 'Optional[int]' = ConditionalField(UInt32Field(), lambda pkt: pkt['flags']['p'])
    #: Context data, with its padding.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, fpt: 'int', length: 'int', flags: 'ContextDataBlockFlags',  # pylint: disable=super-init-not-called,unused-argument
                     presence_vector: 'Optional[int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class ContextStatus(Schema):
    """Header schema for an FPT and its status code in a CTAA message (:rfc:`4067#section-2.5.2`).

    .. versionadded:: 1.13.0

    """

    #: Feature profile type.
    fpt: 'int' = UInt16Field()
    #: Status code.
    status: 'int' = UInt8Field()
    #: Reserved.
    reserved: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, fpt: 'int', status: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument


@schema_final
class RtSolPrMessage(Schema):
    """Header schema for the FMIPv4 Router Solicitation for Proxy Advertisement message (:rfc:`4988#section-5.3`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int' = UInt8Field()
    #: Identifier.
    id: 'int' = UInt16Field()
    #: Options.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', id: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class PrRtAdvMessage(Schema):
    """Header schema for the FMIPv4 Proxy Router Advertisement message (:rfc:`4988#section-5.4`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int' = UInt8Field()
    #: Identifier.
    id: 'int' = UInt16Field()
    #: Options.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', id: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class HIMessage(Schema):
    """Header schema for the FMIPv4 Handover Initiate message (:rfc:`4988#section-5.5`).

    .. versionadded:: 1.13.0

    """

    #: Flags and reserved bits.
    flags: 'HIFlags' = BitField(length=1, namespace={
        's': (0, 1),
        'u': (1, 1),
        'reserved': (2, 6),
    })
    #: Identifier.
    id: 'int' = UInt16Field()
    #: Options.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, flags: 'HIFlags', id: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class HAckMessage(Schema):
    """Header schema for the FMIPv4 Handover Acknowledge message (:rfc:`4988#section-5.6`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int' = UInt8Field()
    #: Identifier.
    id: 'int' = UInt16Field()
    #: Options.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', id: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


class FMIPv4Option(EnumSchema[Enum_FMIPv4OptionType]):
    """Header schema for an FMIPv4 option (:rfc:`4988#section-6`), by type.

    .. versionadded:: 1.13.0

    """

    __default__ = lambda: UnknownFMIPv4Option

    #: Option type.
    type: 'Enum_FMIPv4OptionType' = EnumField(length=1, namespace=Enum_FMIPv4OptionType)
    #: Length of the option, in units of 8 octets, type and length included.
    length: 'int' = UInt8Field()


@schema_final
class UnknownFMIPv4Option(FMIPv4Option):
    """Header schema for an FMIPv4 option not decoded.

    .. versionadded:: 1.13.0

    """

    #: Option data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument


@schema_final
class FMIPv4LinkLayerAddressOption(FMIPv4Option, code=Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format):
    """Header schema for the FMIPv4 Link-Layer Address option (:rfc:`4988#section-6.1`).

    .. versionadded:: 1.13.0

    """

    #: Option-Code.
    code: 'Enum_LLACode' = EnumField(length=1, namespace=Enum_LLACode)
    #: Link-layer address, and its padding.
    lla: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', code: 'Enum_LLACode',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     lla: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class FMIPv4NewIPv4AddressOption(FMIPv4Option, code=Enum_FMIPv4OptionType.New_IPv4_Address):
    """Header schema for the FMIPv4 New IPv4 Address option (:rfc:`4988#section-6.2`).

    .. versionadded:: 1.13.0

    """

    #: Option-Code.
    code: 'Enum_FMIPv4AddressCode' = EnumField(length=1, namespace=Enum_FMIPv4AddressCode)
    #: Reserved.
    reserved: 'int' = UInt8Field()
    #: New IPv4 address.
    address: 'IPv4Address' = IPv4AddressField()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', code: 'Enum_FMIPv4AddressCode',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     reserved: 'int', address: 'IPv4Address | bytes | str | int') -> 'None': ...  # pylint: disable=unused-argument


@schema_final
class FMIPv4NewRouterPrefixInformationOption(FMIPv4Option,
                                             code=Enum_FMIPv4OptionType.New_Router_Prefix_Information):
    """Header schema for the FMIPv4 New Router Prefix Information option (:rfc:`4988#section-6.3`).

    .. versionadded:: 1.13.0

    """

    #: Option-Code.
    code: 'int' = UInt8Field()
    #: Prefix length.
    prefix_length: 'int' = UInt8Field()
    #: Reserved.
    reserved: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', code: 'int',  # pylint: disable=redefined-builtin,super-init-not-called,unused-argument
                     prefix_length: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument
