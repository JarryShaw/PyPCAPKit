# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for HTTP/2 protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.application.httpv2.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv2.schema.HTTPv2`,
   after its module (:issue:`2529`).

"""

import collections
import enum
from typing import TYPE_CHECKING, cast

from pcapkit.const.http.error_code import ErrorCode as Enum_ErrorCode
from pcapkit.const.http.frame import Frame as Enum_Frame
from pcapkit.const.http.setting import Setting as Enum_Setting
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import (ConditionalField, PayloadField, RefusableSchemaField,
                                         SchemaField, SwitchField)
from pcapkit.corekit.fields.numbers import EnumField, NumberField, UInt8Field, UInt32Field
from pcapkit.corekit.fields.strings import BitField, BytesField, PaddingField
from pcapkit.corekit.schema.short_read import carry_cut
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.http.const import _HTTP2_FRAME_SIZE
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = [
    'HTTPv2',

    'FrameType', 'FrameField',
    'UnassignedFrame', 'DataFrame', 'HeadersFrame', 'PriorityFrame',
    'RSTStreamFrame', 'SettingPair', 'SettingsFrame', 'PushPromiseFrame', 'PingFrame',
    'GoawayFrame', 'WindowUpdateFrame', 'ContinuationFrame',
]

if TYPE_CHECKING:
    from typing import Any, Callable, Optional, Type

    from typing_extensions import Self

    from pcapkit.corekit.fields.field import FieldBase as Field
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing_extensions import TypedDict

    class FrameFlags(TypedDict):
        """HTTP frame specific flags."""

        bit_7: int
        bit_6: int
        bit_5: int
        bit_4: int
        bit_3: int
        bit_2: int
        bit_1: int
        bit_0: int

    class StreamID(TypedDict):
        """Stream identifier."""

        #: Reserved bit.
        reserved: int
        #: Stream identifier.
        sid: int

    class StreamDependency(TypedDict):
        """Stream dependency."""

        #: Exclusive flag.
        exclusive: int
        #: Stream dependency identifier.
        sid: int

    class WindowSize(TypedDict):
        """Window size increment."""

        #: Reserved bit.
        reserved: int
        #: Window size increment.
        incr: int


def http_frame_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`HTTPv2.frame` field.

    Args:
        pkt: Packet data.

    Returns:
        Returns a :class:`~pcapkit.protocols.application.httpv2.schema.FrameField`
        wrapped :class:`~pcapkit.protocols.application.httpv2.schema.FrameType`
        instance.

    .. versionchanged:: 1.10.0

       A frame of fixed size whose Length ends inside its fields is read as a
       cut there, which the frame's short read records (:issue:`3273`).

    .. versionchanged:: 1.12.1

       The field is a
       :class:`~pcapkit.protocols.application.httpv2.schema.FrameField`, so a
       frame :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2`
       refuses warns nothing first (:issue:`3798`).

    """
    type = cast('Enum_Frame', pkt['type'])
    schema = FrameType.registry[type]
    # Bounded by the declared Length, leaving the next frame for the payload,
    # and by the buffer, so ``HTTPv2.read`` rejects a Length nothing backs.
    length = min(pkt['length'], pkt['__length__'])
    if pkt['length'] < _HTTP2_FRAME_SIZE.get(type, 0):
        return FrameField(length=length, schema=schema, packet=carry_cut({}))
    return FrameField(length=length, schema=schema)


def _padding_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets of padding a padded frame holds: its Pad Length, but no more than the
    octets its Length leaves after the fields before the padding (:issue:`3273`).

    Args:
        pkt: Packet data, past those fields.

    Returns:
        The Pad Length, or the octets left where fewer. Packing, or past fields that
        overran the frame, where ``__length__`` is below zero, the Pad Length.

    """
    left = cast('int', pkt['__length__'])
    return pkt['pad_len'] if left < 0 else min(pkt['pad_len'], left)


def _settings_length(pkt: 'dict[str, Any]') -> 'int':
    """Octets of a ``SETTINGS`` frame its whole 6-octet settings take (:issue:`3273`).

    Args:
        pkt: Packet data.

    Returns:
        The frame's octets down to a multiple of 6, leaving the rest for
        :meth:`HTTPv2.read <pcapkit.protocols.application.httpv2.protocol.HTTPv2.read>`
        to keep. Packing, where ``__length__`` is unknown, ``__length__``.

    """
    length = cast('int', pkt['__length__'])
    return length - length % 6 if length > 0 else length


@schema_final
class HTTPv2(Schema):
    """Header schema for HTTP/2 packet."""

    #: Length of the frame payload, the 9-octet header excluded.
    length: 'int' = NumberField(length=3, signed=False)
    #: Frame type.
    type: 'Enum_Frame' = EnumField(length=1, namespace=Enum_Frame)
    #: Frame specific flags.
    flags: 'FrameFlags' = BitField(length=1, namespace={
        'bit_7': (0, 1),
        'bit_6': (1, 1),
        'bit_5': (2, 1),
        'bit_4': (3, 1),
        'bit_3': (4, 1),
        'bit_2': (5, 1),
        'bit_1': (6, 1),
        'bit_0': (7, 1),
    })
    #: Stream identifier.
    stream: 'StreamID' = BitField(length=4, namespace={
        'reserved': (0, 1),
        'sid': (1, 31),
    })
    #: Frame payload.
    frame: 'FrameType' = SwitchField(
        selector=http_frame_selector,
    )
    #: Octets after the frame, e.g. the next frame.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, length: 'int', type: 'Enum_Frame', flags: 'FrameFlags', stream: 'StreamID', frame: 'FrameType | bytes', payload: 'bytes | ProtocolBase | Schema') -> 'None': ...


class FrameType(EnumSchema[Enum_Frame]):
    """Header schema for HTTP/2 frame payload."""

    if TYPE_CHECKING:
        # Qualified rather than ``'Flags'``: documentation tools evaluate a class
        # annotation against the module's globals, not the class body, so the
        # bare nested name cannot be found there (#1857).
        __flags__: 'FrameType.Flags'

    __enum__ = collections.defaultdict(lambda: UnassignedFrame)

    class Flags(EnumLookup, enum.IntFlag):
        """Flags enumeration for HTTP/2 frames.

        Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
        shared by every non-registry enumeration. The concrete per-frame
        subclasses below each declare ``class Flags(FrameType.Flags):`` with no
        base list of their own, so they inherit :class:`~pcapkit.corekit.enum.EnumLookup`
        transitively rather than needing it repeated.

        """

    def post_process(self, packet: 'dict[str, Any]') -> 'Schema':
        """Revise ``schema`` data after unpacking process.

        Args:
            packet: Unpacked data.

        Returns:
            Revised schema.

        """
        # Seeded with ``Flags(0)``, as the construct path is, so a frame with no
        # flag set still reports ``__flags__`` as ``Flags``: an ``in`` test on a
        # plain ``int`` raises TypeError. The memberless
        # ``FrameType.Flags``, which Python 3.11+ refuses to call, keeps the
        # plain ``int`` for the frame schemas that inherit it unchanged.
        flags = self.Flags(0) if self.Flags.__members__ else 0
        for key, val in filter(lambda kv: kv[0].startswith('BIT_'),
                               self.Flags.__members__.items()):
            name = key.lower()
            if packet['flags'][name]:
                flags |= val

        # Undefined bits are kept as pseudo-members: a receiver ignores them
        # (RFC 9113, section 4.1), but a rebuild must not erase them.
        raw = sum(packet['flags'][f'bit_{bit}'] << bit for bit in range(8))
        self.__flags__ = flags | (raw & ~int(flags))
        return self


def _frame_refused(frame: 'FrameType', packet: 'dict[str, Any]') -> 'bool':  # pylint: disable=unused-argument
    """Whether :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` refuses a payload read.

    Args:
        frame: Frame payload read.
        packet: Packet data it was read with.

    Returns:
        Whether ``HTTPv2.read`` refuses it, its Length running past the buffer.

    """
    return packet['length'] > packet['__length__']


class FrameField(RefusableSchemaField[FrameType]):
    """The payload of an HTTP/2 frame, in the octets its Length declares.

    A payload :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2`
    refuses takes the warnings of its read with it, the refusal being the only
    signal (:issue:`3798`): one whose fields run past its Length, which a field
    refuses, and one whose Length runs past the buffer. A payload kept hands them
    on, as an option does.

    .. versionadded:: 1.12.1

    """

    def __init__(self, length: 'int | Callable[[dict[str, Any]], int]' = lambda _: -1,
                 schema: 'Optional[Type[FrameType]]' = None,
                 default: 'FrameType | NoValueType | bytes' = NO_VALUE,
                 packet: 'Optional[dict[str, Any]]' = None,
                 callback: 'Callable[[Self, dict[str, Any]], None]' = lambda *_: None) -> 'None':
        super().__init__(length, schema, default, packet, callback, refused=_frame_refused)


@schema_final
class UnassignedFrame(FrameType):
    """Header schema for unassigned HTTP/2 frame payload."""

    #: Frame payload.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...


@schema_final
class DataFrame(FrameType, code=Enum_Frame.DATA):
    """Header schema for HTTP/2 ``DATA`` frames."""

    class Flags(FrameType.Flags):
        """Flags enumeration for HTTP/2 ``DATA`` frames."""

        END_STREAM = BIT_0 = 0x1
        PADDED     = BIT_3 = 0x8

    #: Padding length.
    pad_len: 'int' = ConditionalField(
        UInt8Field(),
        lambda pkt: pkt['flags']['bit_3'],  # PADDED
    )
    # NOTE: Parenthesised, or ``a - b if t else 0`` reads as ``(a - b) if t else 0`` and an
    # unpadded frame reads no data; the guard leaves ``pad_len`` (``NO_VALUE``) unread.
    #: Data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'] - (
        _padding_length(pkt) if pkt['flags']['bit_3'] else 0
    ))
    #: Padding.
    padding: 'bytes' = ConditionalField(
        PaddingField(length=_padding_length),
        lambda pkt: pkt['flags']['bit_3'],  # PADDED
    )

    if TYPE_CHECKING:
        def __init__(self, pad_len: 'Optional[int]', data: 'bytes', padding: 'Optional[bytes]') -> 'None': ...


@schema_final
class HeadersFrame(FrameType, code=Enum_Frame.HEADERS):
    """Header schema for HTTP/2 ``HEADERS`` frames."""

    class Flags(FrameType.Flags):
        """Flags enumeration for HTTP/2 ``HEADERS`` frames."""

        END_STREAM  = BIT_0 = 0x1
        END_HEADERS = BIT_2 = 0x4
        PADDED      = BIT_3 = 0x8
        PRIORITY    = BIT_5 = 0x20

    #: Padding length.
    pad_len: 'int' = ConditionalField(
        UInt8Field(),
        lambda pkt: pkt['flags']['bit_3'],  # PADDED
    )
    #: Stream dependency.
    stream_dep: 'StreamDependency' = ConditionalField(
        BitField(length=4, namespace={
            'exclusive': (0, 1),
            'sid': (1, 31),
        }),
        lambda pkt: pkt['flags']['bit_5'],  # PRIORITY
    )
    #: Weight.
    weight: 'int' = ConditionalField(
        UInt8Field(),
        lambda pkt: pkt['flags']['bit_5'],  # PRIORITY
    )
    # NOTE: Parenthesised as in ``DataFrame.data``.
    #: Header block fragment.
    fragment: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'] - (
        _padding_length(pkt) if pkt['flags']['bit_3'] else 0
    ))
    #: Padding.
    padding: 'bytes' = ConditionalField(
        PaddingField(length=_padding_length),
        lambda pkt: pkt['flags']['bit_3'],  # PADDED
    )

    if TYPE_CHECKING:
        def __init__(self, pad_len: 'Optional[int]', stream_dep: 'Optional[StreamDependency]', weight: 'Optional[int]', fragment: 'bytes', padding: 'Optional[bytes]') -> 'None': ...


@schema_final
class PriorityFrame(FrameType, code=Enum_Frame.PRIORITY):
    """Header schema for HTTP/2 ``PRIORITY`` frames."""

    #: Stream dependency (exclusive, stream ID).
    stream: 'StreamDependency' = BitField(length=4, namespace={
        'exclusive': (0, 1),
        'sid': (1, 31),
    })
    #: Weight.
    weight: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, stream: 'StreamDependency', weight: 'int') -> 'None': ...


@schema_final
class RSTStreamFrame(FrameType, code=Enum_Frame.RST_STREAM):
    """Header schema for HTTP/2 ``RST_STREAM`` frames."""

    #: Error code.
    error: 'Enum_ErrorCode' = EnumField(length=4, namespace=Enum_ErrorCode)

    if TYPE_CHECKING:
        def __init__(self, error: 'Enum_ErrorCode') -> 'None': ...


@schema_final
class SettingPair(Schema):
    """Header schema for HTTP/2 ``SETTINGS`` frame setting pairs."""

    #: Identifier.
    id: 'Enum_Setting' = EnumField(length=2, namespace=Enum_Setting)
    #: Value.
    value: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, id: 'Enum_Setting', value: 'int') -> 'None': ...


@schema_final
class SettingsFrame(FrameType, code=Enum_Frame.SETTINGS):
    """Header schema for HTTP/2 ``SETTINGS`` frames."""

    class Flags(FrameType.Flags):
        """Flags enumeration for HTTP/2 ``SETTINGS`` frames."""

        ACK = BIT_0 = 0x1

    #: Settings.
    settings: 'list[SettingPair]' = ListField(
        length=_settings_length,
        item_type=SchemaField(length=6, schema=SettingPair),
    )

    if TYPE_CHECKING:
        def __init__(self, settings: 'list[SettingPair] | bytes') -> 'None': ...


@schema_final
class PushPromiseFrame(FrameType, code=Enum_Frame.PUSH_PROMISE):
    """Header schema for HTTP/2 ``PUSH_PROMISE`` frames."""

    class Flags(FrameType.Flags):
        """Flags enumeration for HTTP/2 ``PUSH_PROMISE`` frames."""

        END_HEADERS = BIT_2 = 0x4
        PADDED      = BIT_3 = 0x8

    #: Padding length.
    pad_len: 'int' = ConditionalField(
        UInt8Field(),
        lambda pkt: pkt['flags']['bit_3'],  # PADDED
    )
    #: Promised stream ID.
    stream: 'StreamID' = BitField(length=4, namespace={
        'reserved': (0, 1),
        'sid': (1, 31),
    })
    # NOTE: Parenthesised as in ``DataFrame.data``.
    #: Header block fragment.
    fragment: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'] - (
        _padding_length(pkt) if pkt['flags']['bit_3'] else 0
    ))
    #: Padding.
    padding: 'bytes' = ConditionalField(
        PaddingField(length=_padding_length),
        lambda pkt: pkt['flags']['bit_3'],  # PADDED
    )

    if TYPE_CHECKING:
        def __init__(self, pad_len: 'Optional[int]', stream: 'StreamID', fragment: 'bytes', padding: 'Optional[bytes]') -> 'None': ...


@schema_final
class PingFrame(FrameType, code=Enum_Frame.PING):
    """Header schema for HTTP/2 ``PING`` frames."""

    class Flags(FrameType.Flags):
        """Flags enumeration for HTTP/2 ``PING`` frames."""

        ACK = BIT_0 = 0x1

    #: Opaque data.
    data: 'bytes' = BytesField(length=8)

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...


@schema_final
class GoawayFrame(FrameType, code=Enum_Frame.GOAWAY):
    """Header schema for HTTP/2 ``GOAWAY`` frames."""

    #: Last stream ID.
    stream: 'StreamID' = BitField(length=4, namespace={
        'reserved': (0, 1),
        'sid': (1, 31),
    })
    #: Error code.
    error: 'Enum_ErrorCode' = EnumField(length=4, namespace=Enum_ErrorCode)
    #: Additional debug data.
    debug: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, stream: 'StreamID', error: 'Enum_ErrorCode', debug: 'bytes') -> 'None': ...


@schema_final
class WindowUpdateFrame(FrameType, code=Enum_Frame.WINDOW_UPDATE):
    """Header schema for HTTP/2 ``WINDOW_UPDATE`` frames."""

    #: Window size increment.
    size: 'WindowSize' = BitField(length=4, namespace={
        'reserved': (0, 1),
        'incr': (1, 31),
    })

    if TYPE_CHECKING:
        def __init__(self, size: 'WindowSize') -> 'None': ...


@schema_final
class ContinuationFrame(FrameType, code=Enum_Frame.CONTINUATION):
    """Header schema for HTTP/2 ``CONTINUATION`` frames."""

    class Flags(FrameType.Flags):
        """Flags enumeration for HTTP/2 ``CONTINUATION`` frames."""

        END_HEADERS = BIT_2 = 0x4

    #: Header block fragment.
    fragment: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, fragment: 'bytes') -> 'None': ...
