# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for user datagram protocol"""

from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype import AppType as Enum_AppType
from pcapkit.const.reg.apptype import TransportProtocol as Enum_TransportProtocol
from pcapkit.const.udp.option import Option as Enum_Option
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField
from pcapkit.corekit.fields.numbers import (EnumField, PortEnumField, UInt8Field, UInt16Field,
                                            UInt32Field)
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.protocols.transport.udp.const import EXTENDED_LENGTH, OPTION_LENGTHS

__all__ = [
    'UDP',

    'Option',
    'UnassignedOption', 'EndOfOptionList', 'NoOperation', 'AdditionalPayloadChecksum', 'Fragmentation',
    'MaximumDatagramSize', 'MaximumReassembledDatagramSize', 'Echo', 'Timestamp', 'Authentication', 'Experimental',
    'Compression', 'Encryption',
]

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase


#: The surplus area, all of the trailer, where UDP options go (:rfc:`9868#section-7`).
OPTIONS = TrailerBlock('options', lambda pkt: True, lambda pkt, block: len(block))


def _value_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets an option holds past its Kind and Length, or Extended Length.

    Args:
        pkt: The option unpacked so far.

    Returns:
        The Length less 2, or the Extended Length less 4 (:rfc:`9868#section-10`).

    """
    if pkt['length'] == EXTENDED_LENGTH:
        return pkt['ext_length'] - 4
    return pkt['length'] - 2


class Option(EnumSchema[Enum_Option]):
    """Header schema for UDP options (:rfc:`9868#section-10`).

    .. versionadded:: 1.13.0

    """

    __default__ = lambda: UnassignedOption

    #: Option kind.
    kind: 'Enum_Option' = EnumField(length=1, namespace=Enum_Option)
    #: Option length, absent from EOL and NOP, and 255 in the extended format.
    length: 'int' = ConditionalField(
        UInt8Field(),
        lambda pkt: pkt['kind'] > Enum_Option.No_Operation,
    )
    #: Extended Length, present only in the extended format.
    ext_length: 'int' = ConditionalField(
        UInt16Field(),
        lambda pkt: pkt['kind'] > Enum_Option.No_Operation and pkt['length'] == EXTENDED_LENGTH,
    )

    def post_process(self, packet: 'dict[str, Any]') -> 'Schema':
        """Revise ``schema`` data after unpacking process.

        Args:
            packet: Unpacked data.

        Returns:
            Revised schema.

        """
        if self.kind <= Enum_Option.No_Operation:
            self.length = 1
        return self


@schema_final
class UnassignedOption(Option):
    """Header schema for UDP options read by no layout, unknown or malformed ones.

    .. versionadded:: 1.13.0

    """

    #: Option data, absent from EOL and NOP.
    data: 'bytes' = ConditionalField(
        BytesField(length=_value_length),
        lambda pkt: pkt['kind'] > Enum_Option.No_Operation,
    )

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', data: 'Optional[bytes]' = None,
                     ext_length: 'Optional[int]' = None) -> 'None': ...


@schema_final
class EndOfOptionList(Option, code=Enum_Option.End_of_Options_List):
    """Header schema for UDP End of Options List (EOL) option (:rfc:`9868#section-11.1`).

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int') -> 'None': ...


@schema_final
class NoOperation(Option, code=Enum_Option.No_Operation):
    """Header schema for UDP No Operation (NOP) option (:rfc:`9868#section-11.2`).

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int') -> 'None': ...


@schema_final
class AdditionalPayloadChecksum(Option, code=Enum_Option.Additional_Payload_Checksum):
    """Header schema for UDP Additional Payload Checksum (APC) option (:rfc:`9868#section-11.3`).

    .. versionadded:: 1.13.0

    """

    #: CRC32c of the UDP user data, in network byte order.
    checksum: 'bytes' = BytesField(length=4)

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', checksum: 'bytes') -> 'None': ...


@schema_final
class Fragmentation(Option, code=Enum_Option.Fragmentation):
    """Header schema for UDP Fragmentation (FRAG) option (:rfc:`9868#section-11.4`).

    .. versionadded:: 1.13.0

    """

    #: Frag. Start, where the fragment data begins, from the start of the UDP header.
    start: 'int' = UInt16Field()
    #: Identification.
    id: 'int' = UInt32Field()
    #: Frag. Offset, where the fragment data goes in the original datagram.
    offset: 'int' = UInt16Field()
    #: Reassembled Datagram Option Start (RDOS), present only in a terminal
    #: fragment's option, of Length 12.
    rdos: 'int' = ConditionalField(
        UInt16Field(),
        lambda pkt: pkt['length'] == max(OPTION_LENGTHS[Enum_Option.Fragmentation]),
    )

    if TYPE_CHECKING:
        # pylint: disable-next=redefined-builtin
        def __init__(self, kind: 'Enum_Option', length: 'int', start: 'int', id: 'int', offset: 'int',
                     rdos: 'Optional[int]' = None) -> 'None': ...


@schema_final
class MaximumDatagramSize(Option, code=Enum_Option.Maximum_Datagram_Size):
    """Header schema for UDP Maximum Datagram Size (MDS) option (:rfc:`9868#section-11.5`).

    .. versionadded:: 1.13.0

    """

    #: MDS size.
    size: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', size: 'int') -> 'None': ...


@schema_final
class MaximumReassembledDatagramSize(Option, code=Enum_Option.Maximum_Reassembled_Datagram_Size):
    """Header schema for UDP Maximum Reassembled Datagram Size (MRDS) option (:rfc:`9868#section-11.6`).

    .. versionadded:: 1.13.0

    """

    #: MRDS size.
    size: 'int' = UInt16Field()
    #: MRDS segs.
    segs: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', size: 'int', segs: 'int') -> 'None': ...


@schema_final
class Echo(Option, code=[Enum_Option.Request, Enum_Option.Response]):
    """Header schema for UDP Request (REQ) and Response (RES) options (:rfc:`9868#section-11.7`).

    .. versionadded:: 1.13.0

    """

    #: Token.
    token: 'bytes' = BytesField(length=4)

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', token: 'bytes') -> 'None': ...


@schema_final
class Timestamp(Option, code=Enum_Option.Timestamp):
    """Header schema for UDP Timestamp (TIME) option (:rfc:`9868#section-11.8`).

    .. versionadded:: 1.13.0

    """

    #: TS Value (TSval).
    tsval: 'int' = UInt32Field()
    #: TS Echo Reply (TSecr).
    tsecr: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', tsval: 'int', tsecr: 'int') -> 'None': ...


@schema_final
class Authentication(Option, code=Enum_Option.RESERVED_for_Authentication):
    """Header schema for UDP Authentication (AUTH) option (:rfc:`9868#section-11.9`).

    .. versionadded:: 1.13.0

    """

    #: Option contents, which no specification defines yet.
    data: 'bytes' = BytesField(length=_value_length)

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', data: 'bytes',
                     ext_length: 'Optional[int]' = None) -> 'None': ...


@schema_final
class Experimental(Option, code=[Enum_Option.RFC_3692_style_experiments,
                                 Enum_Option.RFC_3692_style_UNSAFE_experiments]):
    """Header schema for UDP Experimental (EXP) and UNSAFE Experimental (UEXP) options
    (:rfc:`9868#section-11.10`, :rfc:`9868#section-12.3`).

    .. versionadded:: 1.13.0

    """

    #: UDP ExID.
    exid: 'int' = UInt16Field()
    #: Option contents, after the ExID.
    data: 'bytes' = BytesField(length=lambda pkt: _value_length(pkt) - 2)

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', exid: 'int', data: 'bytes',
                     ext_length: 'Optional[int]' = None) -> 'None': ...


@schema_final
class Compression(Option, code=Enum_Option.Reserved_for_UNSAFE_Compression):
    """Header schema for UDP UNSAFE Compression (UCMP) option (:rfc:`9868#section-12.1`).

    .. versionadded:: 1.13.0

    """

    #: Option contents, which no specification defines yet.
    data: 'bytes' = BytesField(length=_value_length)

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', data: 'bytes',
                     ext_length: 'Optional[int]' = None) -> 'None': ...


@schema_final
class Encryption(Option, code=Enum_Option.Reserved_for_UNSAFE_Encryption):
    """Header schema for UDP UNSAFE Encryption (UENC) option (:rfc:`9868#section-12.2`).

    .. versionadded:: 1.13.0

    """

    #: Option contents, which no specification defines yet.
    data: 'bytes' = BytesField(length=_value_length)

    if TYPE_CHECKING:
        def __init__(self, kind: 'Enum_Option', length: 'int', data: 'bytes',
                     ext_length: 'Optional[int]' = None) -> 'None': ...


@schema_final
class UDP(Schema):
    """Header schema for UDP packet."""

    #: Source port.
    srcport: 'Enum_AppType' = PortEnumField(length=2, namespace=Enum_AppType,
                                            proto=Enum_TransportProtocol.udp)
    #: Destination port.
    dstport: 'Enum_AppType' = PortEnumField(length=2, namespace=Enum_AppType,
                                            proto=Enum_TransportProtocol.udp)
    #: Length of UDP packet.
    len: 'int' = UInt16Field()
    #: Checksum of UDP packet.
    checksum: 'bytes' = BytesField(length=2)
    #: Payload. A Length below the header's own 8 octets leaves the length
    #: negative, which takes the rest of the datagram.
    payload: 'bytes' = PayloadField(length=lambda pkt: pkt['len'] - 8)
    #: Octets captured past the Length field, the surplus area that holds UDP
    #: options (:rfc:`9868#section-7`); see
    #: :attr:`IPv4.trailer <pcapkit.protocols.internet.ipv4.schema.IPv4.trailer>`.
    trailer: 'bytes' = Extent('len', Covers.PACKET, 8, trailing=(OPTIONS,))

    if TYPE_CHECKING:
        def __init__(self, srcport: 'Enum_AppType | int', dstport: 'Enum_AppType | int', len: 'int',
                     checksum: 'bytes', payload: 'bytes | Schema | ProtocolBase',
                     trailer: 'bytes' = b'') -> 'None': ...
