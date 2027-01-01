# -*- coding: utf-8 -*-
"""data models for RSVP protocol

Each :class:`ObjectContents` subclass is the contents of the objects of a
class (:rfc:`2205#appendix-A`, :rfc:`3209#section-4`, :rfc:`3209#section-5.2`,
:rfc:`2210#section-3`, :rfc:`2747#section-2.1`, :rfc:`2747#section-4.3`,
:rfc:`2750#section-3.1`), each :class:`Subobject` subclass a subobject of an
EXPLICIT_ROUTE or RECORD_ROUTE, and each :class:`IntServParameter` subclass a
parameter of an Integrated Services fragment, their fields named as the RFC
names them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Union

    from aenum import IntEnum

    from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
    from pcapkit.const.reg.transtype import TransType as Enum_TransType
    from pcapkit.const.rsvp.class_num import ClassNum as Enum_ClassNum
    from pcapkit.const.rsvp.error_code import ErrorCode as Enum_ErrorCode
    from pcapkit.const.rsvp.intserv_parameter import IntServParameter as Enum_IntServParameter
    from pcapkit.const.rsvp.intserv_service import IntServService as Enum_IntServService
    from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
    from pcapkit.const.rsvp.p_type import PType as Enum_PType
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['RSVP', 'Object', 'ObjectContents', 'Subobject', 'Session', 'Hop', 'Integrity', 'TimeValues', 'ErrorSpec',
           'SubCodeErrorSpec', 'Scope', 'Style', 'FilterSpec', 'FlowLabelFilterSpec', 'PolicyData',
           'PolicyElement', 'ResvConfirm', 'Label',
           'LabelRequest', 'ATMLabelRequest', 'FrameRelayLabelRequest', 'Route', 'ExplicitSubobject',
           'IPPrefixSubobject', 'ASSubobject', 'RecordSubobject', 'IPAddressSubobject', 'LabelSubobject', 'Hello',
           'Challenge', 'SessionAttribute',
           'RASessionAttribute', 'IntServ', 'IntServFragment', 'IntServParameter', 'RawParameter',
           'TokenBucketTSpec', 'GuaranteedRSpec', 'IntegerParameter', 'FloatParameter']


class ObjectContents(Data):
    """Data model for the decoded contents of an object."""


class Subobject(Data):
    """Data model for a subobject of an EXPLICIT_ROUTE or RECORD_ROUTE object (:rfc:`3209#section-4.3.3`,
    :rfc:`3209#section-4.4.1`)."""


class IntServParameter(Data):
    """Data model for a parameter of an Integrated Services fragment (:rfc:`2210`, appendix 1)."""


@info_final
class Object(Data):
    """Data model for an RSVP object (:rfc:`2205#section-3.1.2`)."""

    #: Length of the object, its header included.
    length: 'int'
    #: Class-Num.
    class_num: 'Enum_ClassNum'
    #: C-Type, the member of the C-Type registry IANA keeps for
    #: :attr:`class_num`, where it keeps one.
    c_type: 'Union[IntEnum, int]'
    #: Contents, decoded by the format
    #: :attr:`RSVP.__object__ <pcapkit.protocols.application.rsvp.protocol.RSVP.__object__>`
    #: registers for :attr:`class_num` and :attr:`c_type`, or as raw octets
    #: where none is registered, they break it, or a capture cut ends inside
    #: them, short of :attr:`length`.
    contents: 'Union[ObjectContents, bytes]'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', class_num: 'Enum_ClassNum', c_type: 'Union[IntEnum, int]',
                     contents: 'Union[ObjectContents, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RSVP(Protocol):
    """Data model for RSVP messages (:rfc:`2205#section-3.1.1`)."""

    #: Version.
    version: 'int'
    #: Flags.
    flags: 'int'
    #: Message Type.
    type: 'Enum_MessageType'
    #: Checksum.
    checksum: 'bytes'
    #: Send_TTL.
    ttl: 'int'
    #: Reserved.
    reserved: 'int'
    #: RSVP Length, the header included.
    length: 'int'
    #: The body, as the format
    #: :attr:`RSVP.__message__ <pcapkit.protocols.application.rsvp.protocol.RSVP.__message__>`
    #: registers for :attr:`type` reads it: for a Message Type of objects, the
    #: objects in the order of the message, the last the octets captured where
    #: a capture cut ends inside its header; raw octets where none is
    #: registered.
    body: 'Any'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`checksum`, present only when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', flags: 'int', type: 'Enum_MessageType',  # pylint: disable=redefined-builtin
                     checksum: 'bytes', ttl: 'int', reserved: 'int', length: 'int',
                     body: 'Any') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Session(ObjectContents):
    """Data model for an IPv4/UDP or IPv6/UDP SESSION object (:rfc:`2205#appendix-A.1`)."""

    #: DestAddress.
    address: 'Union[IPv4Address, IPv6Address]'
    #: Protocol Id.
    protocol: 'Enum_TransType'
    #: E_Police flag, the low bit of Flags.
    police: 'bool'
    #: The other bits of Flags.
    reserved: 'int'
    #: DstPort.
    port: 'int'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]', protocol: 'Enum_TransType',
                     police: 'bool', reserved: 'int', port: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Hop(ObjectContents):
    """Data model for an IPv4 or IPv6 RSVP_HOP object (:rfc:`2205#appendix-A.2`)."""

    #: Next/Previous Hop Address.
    address: 'Union[IPv4Address, IPv6Address]'
    #: Logical Interface Handle.
    lih: 'int'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]', lih: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Integrity(ObjectContents):
    """Data model for an INTEGRITY object (:rfc:`2747#section-2.1`)."""

    #: Handshake Flag (HF), the top bit of Flags.
    handshake: 'bool'
    #: The other bits of Flags, reserved.
    flags: 'int'
    #: The octet after Flags, reserved.
    reserved: 'int'
    #: Key Identifier.
    key_identifier: 'int'
    #: Sequence Number.
    sequence_number: 'int'
    #: Keyed Message Digest, as read rather than verified.
    digest: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, handshake: 'bool', flags: 'int', reserved: 'int', key_identifier: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     sequence_number: 'int', digest: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class TimeValues(ObjectContents):
    """Data model for a TIME_VALUES object (:rfc:`2205#appendix-A.4`)."""

    #: Refresh Period R, in milliseconds.
    refresh_period: 'int'

    if TYPE_CHECKING:
        def __init__(self, refresh_period: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ErrorSpec(ObjectContents):
    """Data model for an IPv4 or IPv6 ERROR_SPEC object (:rfc:`2205#appendix-A.5`)."""

    #: Error Node Address.
    address: 'Union[IPv4Address, IPv6Address]'
    #: InPlace flag, the low bit of Flags.
    in_place: 'bool'
    #: NotGuilty flag, the next bit of Flags.
    not_guilty: 'bool'
    #: Path_State_Removed flag, the bit after NotGuilty (:rfc:`3473#section-4.4`).
    path_state_removed: 'bool'
    #: The other bits of Flags.
    reserved: 'int'
    #: Error Code (:rfc:`2205#appendix-B`).
    code: 'Enum_ErrorCode'
    #: Error Value, the member of the registry of sub-codes IANA keeps for
    #: :attr:`code` where it keeps one, ``Unassigned`` for a value it does not list.
    value: 'Union[IntEnum, int]'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]', in_place: 'bool', not_guilty: 'bool',  # pylint: disable=unused-argument,super-init-not-called
                     path_state_removed: 'bool', reserved: 'int', code: 'Enum_ErrorCode',  # pylint: disable=unused-argument
                     value: 'Union[IntEnum, int]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class SubCodeErrorSpec(ObjectContents):
    """Data model for an IPv4 or IPv6 ERROR_SPEC object of Error Code 1, 12 or 21 (:rfc:`2205#appendix-B`)."""

    #: Error Node Address.
    address: 'Union[IPv4Address, IPv6Address]'
    #: InPlace flag, the low bit of Flags.
    in_place: 'bool'
    #: NotGuilty flag, the next bit of Flags.
    not_guilty: 'bool'
    #: Path_State_Removed flag, the bit after NotGuilty (:rfc:`3473#section-4.4`).
    path_state_removed: 'bool'
    #: The other bits of Flags.
    reserved: 'int'
    #: Error Code (:rfc:`2205#appendix-B`).
    code: 'Enum_ErrorCode'
    #: The ss bits, ``0b00`` for a globally-defined sub-code, ``0b10`` for an
    #: organization-specific and ``0b11`` for a service-specific one.
    ss: 'int'
    #: The u bit, set where the message may update local state and is
    #: forwarded; it must be zero for Error Code 21.
    u: 'bool'
    #: The r bit, reserved; it must be zero.
    r: 'bool'
    #: The sub-code of the low 12 bits, as the member of the registry of sub-codes
    #: IANA keeps for :attr:`code`, ``Unassigned`` for a value it does not list,
    #: where it keeps one and :attr:`ss`, :attr:`u` and :attr:`r` are all zero, or
    #: :attr:`ss` alone for Error Code 21 (:rfc:`2205#appendix-B`); an :class:`int` otherwise.
    value: 'Union[IntEnum, int]'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]', in_place: 'bool', not_guilty: 'bool',  # pylint: disable=unused-argument,super-init-not-called
                     path_state_removed: 'bool', reserved: 'int', code: 'Enum_ErrorCode', ss: 'int',  # pylint: disable=unused-argument
                     u: 'bool', r: 'bool', value: 'Union[IntEnum, int]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class Scope(ObjectContents):
    """Data model for an IPv4 or IPv6 SCOPE list object (:rfc:`2205#appendix-A.6`)."""

    #: Src Addresses, which the RFC lists in ascending order.
    addresses: 'tuple[Union[IPv4Address, IPv6Address], ...]'

    if TYPE_CHECKING:
        def __init__(self, addresses: 'tuple[Union[IPv4Address, IPv6Address], ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Style(ObjectContents):
    """Data model for a STYLE object (:rfc:`2205#appendix-A.7`)."""

    #: Flags, of which the RFC assigns none.
    flags: 'int'
    #: The 19 bits of the Option Vector ahead of Sharing control, which the RFC reserves.
    reserved: 'int'
    #: Sharing control, ``0b01`` for distinct and ``0b10`` for shared reservations.
    sharing: 'int'
    #: Sender selection control, ``0b001`` for wildcard and ``0b010`` for explicit.
    selection: 'int'

    if TYPE_CHECKING:
        def __init__(self, flags: 'int', reserved: 'int', sharing: 'int', selection: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class FilterSpec(ObjectContents):
    """Data model for an IPv4/UDP or IPv6/UDP FILTER_SPEC or SENDER_TEMPLATE object (:rfc:`2205#appendix-A.9`)."""

    #: SrcAddress.
    address: 'Union[IPv4Address, IPv6Address]'
    #: The two octets ahead of SrcPort, which the RFC leaves unused.
    reserved: 'int'
    #: SrcPort, zero for none.
    port: 'int'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]', reserved: 'int', port: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class FlowLabelFilterSpec(ObjectContents):
    """Data model for an IPv6 Flow-label FILTER_SPEC or SENDER_TEMPLATE object (:rfc:`2205#appendix-A.9`)."""

    #: SrcAddress.
    address: 'IPv6Address'
    #: The octet ahead of Flow Label, which the RFC leaves unused.
    reserved: 'int'
    #: Flow Label, of 24 bits.
    flow_label: 'int'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv6Address', reserved: 'int', flow_label: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PolicyData(ObjectContents):
    """Data model for a POLICY_DATA object (:rfc:`2750#section-3.1`)."""

    #: Data Offset, of the Policy Element List from the object header.
    data_offset: 'int'
    #: The 16 bits after Data Offset, reserved.
    reserved: 'int'
    #: Option List, the RSVP objects ahead of the Policy Element List.
    options: 'tuple[Object, ...]'
    #: Policy Element List.
    elements: 'tuple[PolicyElement, ...]'

    if TYPE_CHECKING:
        def __init__(self, data_offset: 'int', reserved: 'int', options: 'tuple[Object, ...]',  # pylint: disable=unused-argument,super-init-not-called
                     elements: 'tuple[PolicyElement, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class PolicyElement(Data):
    """Data model for a policy element of a POLICY_DATA object (:rfc:`2750#section-3.3`)."""

    #: Length of the element, its Length and P-Type included.
    length: 'int'
    #: P-Type.
    p_type: 'Enum_PType'
    #: Policy information, opaque to RSVP.
    information: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, length: 'int', p_type: 'Enum_PType', information: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ResvConfirm(ObjectContents):
    """Data model for an IPv4 or IPv6 RESV_CONFIRM object (:rfc:`2205#appendix-A.14`)."""

    #: Receiver Address.
    address: 'Union[IPv4Address, IPv6Address]'

    if TYPE_CHECKING:
        def __init__(self, address: 'Union[IPv4Address, IPv6Address]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Label(ObjectContents):
    """Data model for an RSVP_LABEL object (:rfc:`3209#section-4.1`)."""

    #: The label, an MPLS or Frame Relay label right aligned, or an ATM label's
    #: VPI in the high 16 bits and its VCI in the low 16.
    label: 'int'

    if TYPE_CHECKING:
        def __init__(self, label: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class LabelRequest(ObjectContents):
    """Data model for a LABEL_REQUEST object without label range (:rfc:`3209#section-4.2.1`)."""

    #: Reserved, ignored on receipt.
    reserved: 'int'
    #: L3PID, the EtherType of the layer 3 protocol the path carries.
    l3pid: 'Enum_EtherType'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', l3pid: 'Enum_EtherType') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ATMLabelRequest(ObjectContents):
    """Data model for a LABEL_REQUEST object with ATM label range (:rfc:`3209#section-4.2.2`)."""

    #: Reserved, ignored on receipt.
    reserved: 'int'
    #: L3PID, the EtherType of the layer 3 protocol the path carries.
    l3pid: 'Enum_EtherType'
    #: M bit, set where the node can merge in the data plane.
    merge: 'bool'
    #: The 3 reserved bits after the M bit.
    min_reserved: 'int'
    #: Minimum VPI, of 12 bits.
    min_vpi: 'int'
    #: Minimum VCI.
    min_vci: 'int'
    #: The 4 reserved bits ahead of Maximum VPI.
    max_reserved: 'int'
    #: Maximum VPI, of 12 bits.
    max_vpi: 'int'
    #: Maximum VCI.
    max_vci: 'int'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', l3pid: 'Enum_EtherType', merge: 'bool', min_reserved: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     min_vpi: 'int', min_vci: 'int', max_reserved: 'int', max_vpi: 'int',
                     max_vci: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class FrameRelayLabelRequest(ObjectContents):
    """Data model for a LABEL_REQUEST object with Frame Relay label range (:rfc:`3209#section-4.2.3`)."""

    #: Reserved, ignored on receipt.
    reserved: 'int'
    #: L3PID, the EtherType of the layer 3 protocol the path carries.
    l3pid: 'Enum_EtherType'
    #: The 7 reserved bits ahead of DLI.
    min_reserved: 'int'
    #: DLCI Length Indicator, ``0`` for 10-bit and ``2`` for 23-bit DLCIs.
    dli: 'int'
    #: Minimum DLCI, of 23 bits.
    min_dlci: 'int'
    #: The 9 reserved bits ahead of Maximum DLCI.
    max_reserved: 'int'
    #: Maximum DLCI, of 23 bits.
    max_dlci: 'int'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', l3pid: 'Enum_EtherType', min_reserved: 'int', dli: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     min_dlci: 'int', max_reserved: 'int', max_dlci: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class Route(ObjectContents):
    """Data model for an EXPLICIT_ROUTE or RECORD_ROUTE object of C-Type 1 (:rfc:`3209#section-4.3`,
    :rfc:`3209#section-4.4`)."""

    #: Subobjects, in the order of the object.
    subobjects: 'tuple[Subobject, ...]'

    if TYPE_CHECKING:
        def __init__(self, subobjects: 'tuple[Subobject, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ExplicitSubobject(Subobject):
    """Data model for an EXPLICIT_ROUTE subobject kept as octets (:rfc:`3209#section-4.3.3`)."""

    #: L bit, set for a loose hop.
    loose: 'bool'
    #: Type, of 7 bits.
    type: 'int'
    #: Length, the L bit, Type and Length included.
    length: 'int'
    #: Contents, past the Length.
    contents: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, loose: 'bool', type: 'int', length: 'int', contents: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class IPPrefixSubobject(Subobject):
    """Data model for an IPv4 or IPv6 prefix subobject of an EXPLICIT_ROUTE (:rfc:`3209#section-4.3.3.2`,
    :rfc:`3209#section-4.3.3.3`)."""

    #: L bit, set for a loose hop.
    loose: 'bool'
    #: Type, ``1`` for IPv4 and ``2`` for IPv6.
    type: 'int'
    #: Length, ``8`` for IPv4 and ``20`` for IPv6.
    length: 'int'
    #: Address, its bits past the prefix ignored on receipt.
    address: 'Union[IPv4Address, IPv6Address]'
    #: Prefix Length, in bits.
    prefix_length: 'int'
    #: Padding, ignored on receipt.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, loose: 'bool', type: 'int', length: 'int', address: 'Union[IPv4Address, IPv6Address]',  # pylint: disable=unused-argument,super-init-not-called,redefined-builtin
                     prefix_length: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class ASSubobject(Subobject):
    """Data model for an Autonomous System number subobject of an EXPLICIT_ROUTE (:rfc:`3209#section-4.3.3.4`)."""

    #: L bit, set for a loose hop.
    loose: 'bool'
    #: Type, ``32``.
    type: 'int'
    #: Length, ``4``.
    length: 'int'
    #: AS number, of 2 octets.
    as_number: 'int'

    if TYPE_CHECKING:
        def __init__(self, loose: 'bool', type: 'int', length: 'int', as_number: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class RecordSubobject(Subobject):
    """Data model for a RECORD_ROUTE subobject kept as octets (:rfc:`3209#section-4.4.1`)."""

    #: Type.
    type: 'int'
    #: Length, the Type and Length included.
    length: 'int'
    #: Contents, past the Length.
    contents: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', contents: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class IPAddressSubobject(Subobject):
    """Data model for an IPv4 or IPv6 address subobject of a RECORD_ROUTE (:rfc:`3209#section-4.4.1.1`,
    :rfc:`3209#section-4.4.1.2`)."""

    #: Type, ``1`` for IPv4 and ``2`` for IPv6.
    type: 'int'
    #: Length, ``8`` for IPv4 and ``20`` for IPv6.
    length: 'int'
    #: Address.
    address: 'Union[IPv4Address, IPv6Address]'
    #: Prefix Length, ``32`` for IPv4 and ``128`` for IPv6.
    prefix_length: 'int'
    #: Local protection available flag, ``0x01`` of Flags.
    local_protection_available: 'bool'
    #: Local protection in use flag, ``0x02`` of Flags.
    local_protection_in_use: 'bool'
    #: The other bits of Flags.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', address: 'Union[IPv4Address, IPv6Address]',  # pylint: disable=unused-argument,super-init-not-called,redefined-builtin
                     prefix_length: 'int', local_protection_available: 'bool', local_protection_in_use: 'bool',  # pylint: disable=unused-argument
                     reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class LabelSubobject(Subobject):
    """Data model for a Label subobject of a RECORD_ROUTE (:rfc:`3209#section-4.4.1.3`)."""

    #: Type, ``3``.
    type: 'int'
    #: Length, the Type and Length included.
    length: 'int'
    #: Global label flag, ``0x01`` of Flags.
    global_label: 'bool'
    #: The other bits of Flags.
    reserved: 'int'
    #: C-Type of the RSVP_LABEL object the label is copied from.
    c_type: 'int'
    #: Contents of that object, decoded as an RSVP_LABEL's of the same C-Type
    #: are, or as raw octets.
    contents: 'Union[Label, bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', global_label: 'bool', reserved: 'int', c_type: 'int',  # pylint: disable=unused-argument,super-init-not-called,redefined-builtin
                     contents: 'Union[Label, bytes]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class Hello(ObjectContents):
    """Data model for a HELLO REQUEST or ACK object (:rfc:`3209#section-5.2`)."""

    #: Src_Instance, the sender's instance, which must not be zero
    #: (:rfc:`3209#section-5.2`).
    src_instance: 'int'
    #: Dst_Instance, the Src_Instance last received from the neighbor, or zero.
    dst_instance: 'int'

    if TYPE_CHECKING:
        def __init__(self, src_instance: 'int', dst_instance: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Challenge(ObjectContents):
    """Data model for a CHALLENGE object (:rfc:`2747#section-4.3`)."""

    #: The 16 bits ahead of the Key Identifier, reserved.
    reserved: 'int'
    #: Key Identifier, of the key the challenged sender signs its response with.
    key_identifier: 'int'
    #: Challenge Cookie.
    cookie: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'int', key_identifier: 'int', cookie: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SessionAttribute(ObjectContents):
    """Data model for a SESSION_ATTRIBUTE object without resource affinities, of C-Type 7
    (:rfc:`3209#section-4.7.1`)."""

    #: Setup Priority, ``0`` the highest of ``0`` to ``7``.
    setup_priority: 'int'
    #: Holding Priority, ``0`` the highest of ``0`` to ``7``.
    holding_priority: 'int'
    #: Local protection desired flag, ``0x01`` of Flags.
    local_protection: 'bool'
    #: Label recording desired flag, ``0x02`` of Flags.
    label_recording: 'bool'
    #: SE Style desired flag, ``0x04`` of Flags.
    se_style: 'bool'
    #: The other bits of Flags.
    reserved: 'int'
    #: Session Name, the Name Length octets ahead of its padding.
    name: 'bytes'
    #: The octets after the Session Name, its NULL padding (:rfc:`3209#section-4.7.1`).
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, setup_priority: 'int', holding_priority: 'int', local_protection: 'bool',  # pylint: disable=unused-argument,super-init-not-called
                     label_recording: 'bool', se_style: 'bool', reserved: 'int', name: 'bytes',  # pylint: disable=unused-argument
                     padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class RASessionAttribute(ObjectContents):
    """Data model for a SESSION_ATTRIBUTE object with resource affinities, of C-Type 1
    (:rfc:`3209#section-4.7.2`)."""

    #: Exclude-any, the attribute filters any of which renders a link unacceptable.
    exclude_any: 'int'
    #: Include-any, the attribute filters any of which renders a link acceptable.
    include_any: 'int'
    #: Include-all, the attribute filters all of which a link must have.
    include_all: 'int'
    #: Setup Priority, ``0`` the highest of ``0`` to ``7``.
    setup_priority: 'int'
    #: Holding Priority, ``0`` the highest of ``0`` to ``7``.
    holding_priority: 'int'
    #: Local protection desired flag, ``0x01`` of Flags.
    local_protection: 'bool'
    #: Label recording desired flag, ``0x02`` of Flags.
    label_recording: 'bool'
    #: SE Style desired flag, ``0x04`` of Flags.
    se_style: 'bool'
    #: The other bits of Flags.
    reserved: 'int'
    #: Session Name, the Name Length octets ahead of its padding.
    name: 'bytes'
    #: The octets after the Session Name, its NULL padding (:rfc:`3209#section-4.7.1`).
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, exclude_any: 'int', include_any: 'int', include_all: 'int', setup_priority: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     holding_priority: 'int', local_protection: 'bool', label_recording: 'bool', se_style: 'bool',  # pylint: disable=unused-argument
                     reserved: 'int', name: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class IntServ(ObjectContents):
    """Data model for the Integrated Services contents of a FLOWSPEC or SENDER_TSPEC object of C-Type 2
    (:rfc:`2210#section-3`), laid out by the message construction rules of its appendix 1."""

    #: Message format version, ``0``.
    version: 'int'
    #: The 12 unused bits after the version.
    reserved: 'int'
    #: Overall length, in 32-bit words past the message header.
    length: 'int'
    #: Per-service data fragments, in the order of the message.
    fragments: 'tuple[IntServFragment, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', reserved: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     fragments: 'tuple[IntServFragment, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class IntServFragment(Data):
    """Data model for a per-service data fragment of Integrated Services contents (:rfc:`2210`, appendix 1)."""

    #: Service number, ``1`` for the default general parameters.
    service: 'Enum_IntServService'
    #: Break bit, set where the service was unsupported along the path.
    break_bit: 'bool'
    #: The 7 reserved bits after the break bit.
    reserved: 'int'
    #: Service data length, in 32-bit words past the fragment header.
    length: 'int'
    #: Parameters, in the order of the fragment.
    parameters: 'tuple[IntServParameter, ...]'

    if TYPE_CHECKING:
        def __init__(self, service: 'Enum_IntServService', break_bit: 'bool', reserved: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     parameters: 'tuple[IntServParameter, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class RawParameter(IntServParameter):
    """Data model for an Integrated Services parameter kept as octets (:rfc:`2210`, appendix 1)."""

    #: Parameter number, the member of IANA's registry for a general one, below
    #: ``128``; an :class:`int` for one its service defines (:rfc:`2215#section-2`).
    number: 'Union[Enum_IntServParameter, int]'
    #: INVALID flag, the top bit of the flags.
    invalid: 'bool'
    #: The other 7 bits of the flags.
    flags: 'int'
    #: Parameter length, in 32-bit words past the parameter header.
    length: 'int'
    #: Data, past the parameter header.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, number: 'Union[Enum_IntServParameter, int]', invalid: 'bool', flags: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class TokenBucketTSpec(IntServParameter):
    """Data model for a TOKEN_BUCKET_TSPEC parameter, number 127 (:rfc:`2215#section-3`)."""

    #: Parameter number, ``127``.
    number: 'Enum_IntServParameter'
    #: INVALID flag, the top bit of the flags.
    invalid: 'bool'
    #: The other 7 bits of the flags.
    flags: 'int'
    #: Parameter length, ``5``.
    length: 'int'
    #: Token bucket rate [r], in bytes per second.
    rate: 'float'
    #: Token bucket size [b], in bytes.
    bucket_size: 'float'
    #: Peak data rate [p], in bytes per second.
    peak_rate: 'float'
    #: Minimum policed unit [m], in bytes.
    min_policed_unit: 'int'
    #: Maximum packet size [M], in bytes.
    max_packet_size: 'int'

    if TYPE_CHECKING:
        def __init__(self, number: 'Enum_IntServParameter', invalid: 'bool', flags: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     rate: 'float', bucket_size: 'float', peak_rate: 'float', min_policed_unit: 'int',  # pylint: disable=unused-argument
                     max_packet_size: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class GuaranteedRSpec(IntServParameter):
    """Data model for a Guaranteed service RSpec parameter, number 130 of service 2 (:rfc:`2212`)."""

    #: Parameter number, ``130``.
    number: 'int'
    #: INVALID flag, the top bit of the flags.
    invalid: 'bool'
    #: The other 7 bits of the flags.
    flags: 'int'
    #: Parameter length, ``2``.
    length: 'int'
    #: Rate [R], in bytes per second.
    rate: 'float'
    #: Slack term [S], in microseconds.
    slack: 'int'

    if TYPE_CHECKING:
        def __init__(self, number: 'int', invalid: 'bool', flags: 'int', length: 'int', rate: 'float',  # pylint: disable=unused-argument,super-init-not-called
                     slack: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class IntegerParameter(IntServParameter):
    """Data model for an ADSPEC's Integrated Services parameter of a 32-bit unsigned integer, the composed IS
    hop count, minimum path latency or path MTU, or a composed C or D term (:rfc:`2210#section-3.3`)."""

    #: Parameter number, the member of IANA's registry for a general one, below
    #: ``128``; an :class:`int` for one its service defines (:rfc:`2215#section-2`).
    number: 'Union[Enum_IntServParameter, int]'
    #: INVALID flag, the top bit of the flags.
    invalid: 'bool'
    #: The other 7 bits of the flags.
    flags: 'int'
    #: Parameter length, ``1``.
    length: 'int'
    #: The value, a count of IS hops, microseconds of latency, bytes of MTU, or
    #: for a C term bytes and a D term microseconds.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, number: 'Union[Enum_IntServParameter, int]', invalid: 'bool', flags: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     length: 'int', value: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements


@info_final
class FloatParameter(IntServParameter):
    """Data model for an ADSPEC's Integrated Services parameter of a single-precision IEEE floating point
    number, the composed path bandwidth estimate (:rfc:`2210#section-3.3.2`)."""

    #: Parameter number, ``6``.
    number: 'Enum_IntServParameter'
    #: INVALID flag, the top bit of the flags.
    invalid: 'bool'
    #: The other 7 bits of the flags.
    flags: 'int'
    #: Parameter length, ``1``.
    length: 'int'
    #: The value, in bytes per second.
    value: 'float'

    if TYPE_CHECKING:
        def __init__(self, number: 'Enum_IntServParameter', invalid: 'bool', flags: 'int', length: 'int',  # pylint: disable=unused-argument,super-init-not-called
                     value: 'float') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements
