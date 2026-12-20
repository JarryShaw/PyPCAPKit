# -*- coding: utf-8 -*-
"""data models for RSVP protocol

Each :class:`ObjectContents` subclass is the contents of the objects of a
class (:rfc:`2205#appendix-A`, :rfc:`3209#section-4`, :rfc:`3209#section-5.2`),
its fields named as the RFC names them.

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
    from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['RSVP', 'Object', 'ObjectContents', 'Session', 'Hop', 'TimeValues', 'ErrorSpec', 'SubCodeErrorSpec',
           'Scope', 'Style', 'FilterSpec', 'FlowLabelFilterSpec', 'ResvConfirm', 'Label', 'LabelRequest',
           'ATMLabelRequest', 'FrameRelayLabelRequest', 'Hello']


class ObjectContents(Data):
    """Data model for the decoded contents of an object."""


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
    #: forwarded; zero for Error Code 21.
    u: 'bool'
    #: The r bit, reserved and zero; zero for Error Code 21 too.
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
class Hello(ObjectContents):
    """Data model for a HELLO REQUEST or ACK object (:rfc:`3209#section-5.2`)."""

    #: Src_Instance, the sender's instance, never zero.
    src_instance: 'int'
    #: Dst_Instance, the Src_Instance last received from the neighbor, or zero.
    dst_instance: 'int'

    if TYPE_CHECKING:
        def __init__(self, src_instance: 'int', dst_instance: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
