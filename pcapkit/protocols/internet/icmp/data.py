# -*- coding: utf-8 -*-
"""data model for the ICMP Extension Structure

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional

    from pcapkit.const.icmp.card_option_type import CARDOptionType as Enum_CARDOptionType
    from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as Enum_CXTPMessageType
    from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
    from pcapkit.const.icmp.fmipv4_address_code import FMIPv4AddressCode as Enum_FMIPv4AddressCode
    from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as Enum_FMIPv4OptionType
    from pcapkit.const.mh.lla_code import LLACode as Enum_LLACode
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.protocols.internet.icmpv6.data import NDOption as Data_NDOption

__all__ = [
    'Extension',

    'ExtensionObject', 'UnknownObject', 'MPLSLabelStackObject', 'InterfaceInformationObject',
    'NodeIdentificationObject', 'ExtendedInterfaceInformationObject',
    'InterfaceIdentificationByName', 'InterfaceIdentificationByIndex', 'InterfaceIdentificationByAddress',
    'ExtendedInformationObject', 'ReflectAllObject',

    'LabelStackEntry', 'AddressSubObject', 'NameSubObject',

    'MobilityMessage', 'CARDMessage', 'CXTPMessage',
    'CARDOption', 'UnknownCARDOption', 'CARDSignatureOption', 'CARDRequestOption', 'CARDReplyOption',
    'CARDSubOption',
    'UnknownCXTPMessage', 'CTARMessage', 'CTAAMessage', 'ContextDataBlock', 'ContextStatus',
    'RtSolPrMessage', 'PrRtAdvMessage', 'HIMessage', 'HAckMessage',
    'FMIPv4Option', 'UnknownFMIPv4Option', 'FMIPv4LinkLayerAddressOption', 'FMIPv4NewIPv4AddressOption',
    'FMIPv4NewRouterPrefixInformationOption',
]


@info_final
class Extension(Data):
    """Data model for the ICMP Extension Structure (:rfc:`4884#section-7`).

    .. versionadded:: 1.13.0

    """

    #: ICMP extension version number, ``2``.
    version: 'int'
    #: Reserved, the 12 bits after :attr:`version`.
    reserved: 'int'
    #: Checksum over the structure; all zero when none was sent.
    checksum: 'bytes'
    #: Extension objects, in the order read.
    objects: 'tuple[ExtensionObject, ...]'

    if TYPE_CHECKING:
        #: One to three octets after :attr:`objects`, too few for an object
        #: header, present only where a :data:`~pcapkit.utilities.config.MIMIC`
        #: of ``wireshark`` reads them.
        excess: 'bytes'
        #: Octets after the header, not decoded, present only where a
        #: :data:`~pcapkit.utilities.config.MIMIC` of ``wireshark`` reads a
        #: version other than 1 and 2, past which it reads no object.
        data: 'bytes'
        #: Outcome of verifying :attr:`checksum`, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', reserved: 'int', checksum: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     objects: 'tuple[ExtensionObject, ...]') -> 'None': ...  # pylint: disable=unused-argument


class ExtensionObject(Data):
    """Data model for an ICMP extension object (:rfc:`4884#section-8`).

    .. versionadded:: 1.13.0

    """

    #: Length of the object, in octets, object header included.
    length: 'int'
    #: Object class.
    class_num: 'Enum_ExtensionClass'
    #: Object sub-type.
    c_type: 'int'


@info_final
class UnknownObject(ExtensionObject):
    """Data model for an extension object not decoded.

    .. versionadded:: 1.13.0

    """

    #: Object payload, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class LabelStackEntry(Data):
    """Data model for an MPLS label stack entry (:rfc:`4950#section-5`).

    .. versionadded:: 1.13.0

    """

    #: Label.
    label: 'int'
    #: Experimental use.
    exp: 'int'
    #: Bottom of stack.
    s: 'bool'
    #: Time to live.
    ttl: 'int'

    if TYPE_CHECKING:
        def __init__(self, label: 'int', exp: 'int', s: 'bool', ttl: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class MPLSLabelStackObject(ExtensionObject):
    """Data model for the Incoming MPLS Label Stack object (:rfc:`4950#section-5`).

    .. versionadded:: 1.13.0

    """

    #: Label stack entries, top of the stack first.
    entries: 'tuple[LabelStackEntry, ...]'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     entries: 'tuple[LabelStackEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class AddressSubObject(Data):
    """Data model for an IP Address Sub-Object (:rfc:`5837#section-4.2`).

    .. versionadded:: 1.13.0

    """

    #: Address family identifier, ``1`` for IPv4 or ``2`` for IPv6.
    afi: 'int'
    #: Reserved, as captured.
    reserved: 'bytes'
    #: IP address.
    address: 'IPv4Address | IPv6Address'

    if TYPE_CHECKING:
        def __init__(self, afi: 'int', reserved: 'bytes', address: 'IPv4Address | IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class NameSubObject(Data):
    """Data model for an Interface or Node Name Sub-Object (:rfc:`5837#section-4.3`).

    .. versionadded:: 1.13.0

    """

    #: Length of the sub-object, in octets, this field included.
    length: 'int'
    #: Name octets, in UTF-8, with their ASCII NUL padding, as captured.
    name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class InterfaceInformationObject(ExtensionObject):
    """Data model for the Interface Information Object (:rfc:`5837#section-4`).

    Which of the optional pieces are present is what :attr:`c_type` says.

    .. versionadded:: 1.13.0

    """

    #: Interface role, bits 0 and 1 of :attr:`c_type`.
    role: 'int'
    #: Reserved 1, bit 2 of :attr:`c_type`.
    reserved_1: 'int'
    #: Reserved 2, bit 3 of :attr:`c_type`.
    reserved_2: 'int'
    #: ifIndex.
    if_index: 'Optional[int]'
    #: IP Address Sub-Object.
    address: 'Optional[AddressSubObject]'
    #: Interface Name Sub-Object.
    name: 'Optional[NameSubObject]'
    #: MTU.
    mtu: 'Optional[int]'
    #: Octets after the pieces present, which a receiver ignores, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', role: 'int', reserved_1: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     reserved_2: 'int', if_index: 'Optional[int]', address: 'Optional[AddressSubObject]',  # pylint: disable=unused-argument
                     name: 'Optional[NameSubObject]', mtu: 'Optional[int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class NodeIdentificationObject(ExtensionObject):
    """Data model for the Node Identification Object (draft-fenner-intarea-extended-icmp-hostid-01 section 3).

    Which of the optional pieces are present is what :attr:`c_type` says.

    .. versionadded:: 1.13.0

    """

    #: Reserved, bits 0 to 4 of :attr:`c_type`.
    reserved: 'int'
    #: Rsvd2, bit 7 of :attr:`c_type`.
    reserved_2: 'int'
    #: Node IP Address Sub-Object.
    address: 'Optional[AddressSubObject]'
    #: Node Name Sub-Object.
    name: 'Optional[NameSubObject]'
    #: Octets after the pieces present, which a receiver ignores, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', reserved: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     reserved_2: 'int', address: 'Optional[AddressSubObject]', name: 'Optional[NameSubObject]',  # pylint: disable=unused-argument
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExtendedInterfaceInformationObject(ExtensionObject):
    """Data model for the Extended Interface Information Object (draft-mitchell-intarea-rfc5837bis-02 section 5).

    Which of the optional pieces are present is what :attr:`c_type` says.

    .. versionadded:: 1.13.0

    """

    #: Extended interface role, bits 0 to 3 of :attr:`c_type`.
    role: 'int'
    #: ifIndex.
    if_index: 'Optional[int]'
    #: IP Address Sub-Object.
    address: 'Optional[AddressSubObject]'
    #: Interface Name Sub-Object.
    name: 'Optional[NameSubObject]'
    #: MTU.
    mtu: 'Optional[int]'
    #: Octets after the pieces present, which a receiver ignores, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', role: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     if_index: 'Optional[int]', address: 'Optional[AddressSubObject]',  # pylint: disable=unused-argument
                     name: 'Optional[NameSubObject]', mtu: 'Optional[int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class InterfaceIdentificationByName(ExtensionObject):
    """Data model for an Interface Identification Object naming the interface (:rfc:`8335#section-2.1`).

    .. versionadded:: 1.13.0

    """

    #: Interface name, with its ASCII NUL padding, as captured.
    name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class InterfaceIdentificationByIndex(ExtensionObject):
    """Data model for an Interface Identification Object giving the interface's index (:rfc:`8335#section-2.1`).

    .. versionadded:: 1.13.0

    """

    #: if-index.
    if_index: 'int'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', if_index: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class InterfaceIdentificationByAddress(ExtensionObject):
    """Data model for an Interface Identification Object giving an address of the interface (:rfc:`8335#section-2.1`).

    .. versionadded:: 1.13.0

    """

    #: Address family identifier, from IANA's Address Family Numbers.
    afi: 'int'
    #: Number of significant octets of :attr:`address`.
    address_length: 'int'
    #: Reserved.
    reserved: 'int'
    #: Address, its significant octets and their zero padding, as captured.
    address: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', afi: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     address_length: 'int', reserved: 'int', address: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ExtendedInformationObject(ExtensionObject):
    """Data model for the Extended Information Object of the Pointer sub-type (:rfc:`8883#section-3.1`).

    .. versionadded:: 1.13.0

    """

    #: Octet offset within the invoking packet where a limit was exceeded,
    #: which may point past the octets quoted.
    pointer: 'int'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', pointer: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class ReflectAllObject(ExtensionObject):
    """Data model for the Reflect All Object (draft-ietf-6man-icmpv6-reflection-19 section 5).

    Its C-Type says whether it is a request's (0), or a reply's with no error
    (1) or of an unsupported object (2).

    .. versionadded:: 1.13.0

    """

    #: Object payload, as captured. A request's placeholder, or the request a
    #: reply reflects, from its IPv6 header on.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ExtensionClass', c_type: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


class MobilityMessage(Data):
    """Data model for the body of an Experimental Mobility message (:rfc:`4065#section-8`), by subtype.

    .. versionadded:: 1.13.0

    """


@info_final
class CARDMessage(MobilityMessage):
    """Data model for the body of a CARD message (:rfc:`4066#section-5.1.1`).

    .. versionadded:: 1.13.0

    """

    #: Options, in the order read, with SEND's RSA Signature option of ICMPv6
    #: (:rfc:`4066#section-6.3`) among them as a Neighbor Discovery option.
    options: 'tuple[CARDOption | Data_NDOption, ...]'

    if TYPE_CHECKING:
        def __init__(self, options: 'tuple[CARDOption | Data_NDOption, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


class CARDOption(Data):
    """Data model for a CARD option (:rfc:`4066#section-5.1.2`).

    .. versionadded:: 1.13.0

    """

    #: Option type.
    type: 'Enum_CARDOptionType'
    #: Length of the option, in units of 8 octets, type and length included.
    length: 'int'


@info_final
class UnknownCARDOption(CARDOption):
    """Data model for a CARD option not decoded.

    .. versionadded:: 1.13.0

    """

    #: Option data, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class CARDSignatureOption(CARDOption):
    """Data model for the CARD MN-AR signature option (:rfc:`4066#section-6.3`), laid out
    as SEND's RSA Signature option (:rfc:`3971#section-5.2`).

    .. versionadded:: 1.13.0

    """

    #: Reserved, which a receiver ignores.
    reserved: 'int'
    #: Key Hash, the leftmost 128 bits of the SHA-1 hash of the signing key.
    key_hash: 'bytes'
    #: Digital Signature, with its padding, as captured.
    signature: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', reserved: 'int', key_hash: 'bytes',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     signature: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class CARDSubOption(Data):
    """Data model for a CARD sub-option (:rfc:`4066#section-5.1.3`).

    .. versionadded:: 1.13.0

    """

    #: Sub-option type.
    type: 'int'
    #: Length of the sub-option, in units of 8 octets, type and length included.
    length: 'int'
    #: Sub-option data, with its padding, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class CARDRequestOption(CARDOption):
    """Data model for the CARD Request option (:rfc:`4066#section-5.1.2.1`).

    .. versionadded:: 1.13.0

    """

    #: Version, ``1``.
    version: 'int'
    #: P flag, set when the sender can piggyback CARD messages.
    p: 'bool'
    #: C flag, set when the sender wants the capabilities of the candidate access routers.
    c: 'bool'
    #: A flag, set when the sender wants no reverse address translation.
    a: 'bool'
    #: T flag, set when the sender wants all certificates.
    t: 'bool'
    #: Reserved.
    reserved: 'int'
    #: Sequence number.
    sequence: 'int'
    #: Sub-options, in the order read.
    sub_options: 'tuple[CARDSubOption, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', version: 'int', p: 'bool', c: 'bool', a: 'bool',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     t: 'bool', reserved: 'int', sequence: 'int',  # pylint: disable=unused-argument
                     sub_options: 'tuple[CARDSubOption, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class CARDReplyOption(CARDOption):
    """Data model for the CARD Reply option (:rfc:`4066#section-5.1.2.2`).

    .. versionadded:: 1.13.0

    """

    #: Version, ``1``.
    version: 'int'
    #: P flag, set when the sender can piggyback CARD messages.
    p: 'bool'
    #: U flag, set on an unsolicited reply.
    u: 'bool'
    #: L flag, set on the last message of a reply.
    l: 'bool'
    #: Reserved.
    reserved: 'int'
    #: Sequence number.
    sequence: 'int'
    #: Sub-options, in the order read.
    sub_options: 'tuple[CARDSubOption, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CARDOptionType', length: 'int', version: 'int', p: 'bool', u: 'bool', l: 'bool',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'int', sequence: 'int', sub_options: 'tuple[CARDSubOption, ...]') -> 'None': ...  # pylint: disable=unused-argument


class CXTPMessage(MobilityMessage):
    """Data model for a CXTP message (:rfc:`4067#section-2.5`).

    .. versionadded:: 1.13.0

    """

    #: Version, ``1``.
    version: 'int'
    #: Message type.
    type: 'Enum_CXTPMessageType'
    #: V flag, set when the addresses are IPv4 rather than IPv6.
    v: 'bool'
    #: Message length, in octets.
    length: 'int'


@info_final
class UnknownCXTPMessage(CXTPMessage):
    """Data model for a CXTP message not decoded.

    .. versionadded:: 1.13.0

    """

    #: The 7 bits after :attr:`v`.
    flags: 'int'
    #: Message body, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_CXTPMessageType', v: 'bool', length: 'int', flags: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ContextDataBlock(Data):
    """Data model for a Context Data Block (:rfc:`4067#section-2.4`).

    .. versionadded:: 1.13.0

    """

    #: Feature profile type.
    fpt: 'int'
    #: Length of the block, in units of 8 octets, its first four octets included.
    length: 'int'
    #: P flag, set when the presence vector is present.
    p: 'bool'
    #: Reserved.
    reserved: 'int'
    #: Presence vector.
    presence_vector: 'Optional[int]'
    #: Context data, with its padding, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, fpt: 'int', length: 'int', p: 'bool', reserved: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long
                     presence_vector: 'Optional[int]', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class CTARMessage(CXTPMessage):
    """Data model for the Context Transfer Activate Request message (:rfc:`4067#section-2.5.1`).

    .. versionadded:: 1.13.0

    """

    #: A flag, set when the MN requests an acknowledgement.
    a: 'bool'
    #: Reserved.
    reserved: 'int'
    #: MN's previous IP address.
    previous_address: 'IPv4Address | IPv6Address'
    #: Previous or new AR IP address.
    ar_address: 'IPv4Address | IPv6Address'
    #: Sequence number.
    sequence: 'int'
    #: MN authorization token.
    token: 'bytes'
    #: Requested context data blocks.
    blocks: 'tuple[ContextDataBlock, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_CXTPMessageType', v: 'bool', length: 'int', a: 'bool',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'int', previous_address: 'IPv4Address | IPv6Address',  # pylint: disable=unused-argument
                     ar_address: 'IPv4Address | IPv6Address', sequence: 'int', token: 'bytes',  # pylint: disable=unused-argument
                     blocks: 'tuple[ContextDataBlock, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ContextStatus(Data):
    """Data model for an FPT and its status code in a CTAA message (:rfc:`4067#section-2.5.2`).

    .. versionadded:: 1.13.0

    """

    #: Feature profile type not transferred.
    fpt: 'int'
    #: Status code, the reason.
    status: 'int'
    #: Reserved.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, fpt: 'int', status: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,line-too-long


@info_final
class CTAAMessage(CXTPMessage):
    """Data model for the Context Transfer Activate Acknowledge message (:rfc:`4067#section-2.5.2`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int'
    #: MN's previous IP address.
    previous_address: 'IPv4Address | IPv6Address'
    #: FPTs not transferred, and why.
    statuses: 'tuple[ContextStatus, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_CXTPMessageType', v: 'bool', length: 'int', reserved: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     previous_address: 'IPv4Address | IPv6Address',  # pylint: disable=unused-argument
                     statuses: 'tuple[ContextStatus, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class RtSolPrMessage(MobilityMessage):
    """Data model for the FMIPv4 Router Solicitation for Proxy Advertisement message (:rfc:`4988#section-5.3`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int'
    #: Identifier, which a reply copies.
    id: 'int'
    #: Options, in the order read.
    options: 'tuple[FMIPv4Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', id: 'int', options: 'tuple[FMIPv4Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class PrRtAdvMessage(MobilityMessage):
    """Data model for the FMIPv4 Proxy Router Advertisement message (:rfc:`4988#section-5.4`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int'
    #: Identifier of the solicitation answered, or zero if unsolicited.
    id: 'int'
    #: Options, in the order read.
    options: 'tuple[FMIPv4Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', id: 'int', options: 'tuple[FMIPv4Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class HIMessage(MobilityMessage):
    """Data model for the FMIPv4 Handover Initiate message (:rfc:`4988#section-5.5`).

    .. versionadded:: 1.13.0

    """

    #: S flag, set when the sender asks for a new care-of address.
    s: 'bool'
    #: U flag, set when the sender asks for packets towards the node its options
    #: name to be buffered.
    u: 'bool'
    #: Reserved.
    reserved: 'int'
    #: Identifier, which a reply copies.
    id: 'int'
    #: Options, in the order read.
    options: 'tuple[FMIPv4Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, s: 'bool', u: 'bool', reserved: 'int', id: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     options: 'tuple[FMIPv4Option, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class HAckMessage(MobilityMessage):
    """Data model for the FMIPv4 Handover Acknowledge message (:rfc:`4988#section-5.6`).

    .. versionadded:: 1.13.0

    """

    #: Reserved.
    reserved: 'int'
    #: Identifier of the HI message answered.
    id: 'int'
    #: Options, in the order read.
    options: 'tuple[FMIPv4Option, ...]'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', id: 'int', options: 'tuple[FMIPv4Option, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


class FMIPv4Option(Data):
    """Data model for an FMIPv4 option (:rfc:`4988#section-6`).

    .. versionadded:: 1.13.0

    """

    #: Option type.
    type: 'Enum_FMIPv4OptionType'
    #: Length of the option, in units of 8 octets, type and length included.
    length: 'int'


@info_final
class UnknownFMIPv4Option(FMIPv4Option):
    """Data model for an FMIPv4 option not decoded.

    .. versionadded:: 1.13.0

    """

    #: Option data, as captured.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class FMIPv4LinkLayerAddressOption(FMIPv4Option):
    """Data model for the FMIPv4 Link-Layer Address option (:rfc:`4988#section-6.1`).

    .. versionadded:: 1.13.0

    """

    #: Option-Code, which names the node or access point the address is of.
    code: 'Enum_LLACode'
    #: Link-layer address and its padding, as captured, since their split is the link's.
    lla: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', code: 'Enum_LLACode', lla: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class FMIPv4NewIPv4AddressOption(FMIPv4Option):
    """Data model for the FMIPv4 New IPv4 Address option (:rfc:`4988#section-6.2`).

    .. versionadded:: 1.13.0

    """

    #: Option-Code, which names the address carried.
    code: 'Enum_FMIPv4AddressCode'
    #: Reserved.
    reserved: 'int'
    #: The address, of the NAR or a care-of address of the MN.
    address: 'IPv4Address'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', code: 'Enum_FMIPv4AddressCode',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'int', address: 'IPv4Address') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class FMIPv4NewRouterPrefixInformationOption(FMIPv4Option):
    """Data model for the FMIPv4 New Router Prefix Information option (:rfc:`4988#section-6.3`).

    .. versionadded:: 1.13.0

    """

    #: Option-Code.
    code: 'int'
    #: Number of leading bits of the NAR's IP address that are its network number.
    prefix_length: 'int'
    #: Reserved.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_FMIPv4OptionType', length: 'int', code: 'int', prefix_length: 'int',  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
                     reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument
