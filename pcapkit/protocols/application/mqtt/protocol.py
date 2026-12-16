# -*- coding: utf-8 -*-
"""MQTT - Message Queuing Telemetry Transport
================================================

.. module:: pcapkit.protocols.application.mqtt.protocol

:mod:`pcapkit.protocols.application.mqtt.protocol` holds
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`, the abstract base of the
MQTT family at TCP port 1883 (section 4.2 of `MQTT Version 3.1.1`_ and of
`MQTT Version 5.0`_), and
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext`, which names the
version of packets that do not carry it. Each version is a member of its own, by
the Protocol Level its CONNECT packet gives:

.. list-table::
   :header-rows: 1

   * - Protocol Level
     - Class
     - Specification
   * - 4
     - :class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311`
     - `MQTT Version 3.1.1`_
   * - 5
     - :class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`
     - `MQTT Version 5.0`_, which adds properties, reason codes and the AUTH packet

Every Control Packet opens with the same fixed header, its packet type, its flags
and its Remaining Length, but only CONNECT carries the version. So the octets pick
the member where they can:

* a CONNECT packet, by its Protocol Level; another Protocol Name, as MQTT 3.1's
  ``MQIsdp``, or Protocol Level is refused;
* an AUTH packet, which only MQTT 5.0 defines, as
  :class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`;
* a CONNACK or UNSUBACK packet, by its Remaining Length, 2 in MQTT 3.1.1 alone;
* a PUBACK, PUBREC, PUBREL or PUBCOMP packet with a Remaining Length over 2, or a
  DISCONNECT packet with one over 0, as
  :class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`, since only MQTT
  5.0 gives them a reason code.

Any other packet's octets do not tell the versions apart, so it takes the version
an :class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext` names, and is
refused without one rather than guessed (:issue:`2574`); on TCP port 1883 it is
then kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.mqtt.protocol import MQTTContext

   extraction = pcapkit.extract('mqtt.pcap', context=MQTTContext(5))

A segment may carry several Control Packets, and each further one is a further
layer of the member that read the first, as :issue:`2536` reads HTTP/2 frames.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType
from pcapkit.corekit.context import ContextRegistry, ProtocolContext
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.mqtt.const import (MQTT_FLAGS_0010, MQTT_HEAD_MAX,
                                                      MQTT_HEADER_MIN, MQTT_LEVELS,
                                                      MQTT_PROTOCOL_NAME, MQTT_STRING_MAX,
                                                      MQTT_VARIABLE_INTEGER_MAX,
                                                      MQTT_VARIABLE_INTEGER_OCTETS, MQTT_WILDCARDS)
from pcapkit.protocols.application.mqtt.schema import mqtt_packet_length, mqtt_variable_integer
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['MQTT', 'MQTTContext']

#: The TCP port registry :meth:`MQTT.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_TCP: 'ModuleDescriptor[AppType_TCP]' = ModuleDescriptor('pcapkit.const.reg.apptype.tcp', 'TCP')

#: tuple[tuple[int, ModuleDescriptor[MQTT]], ...]: Each Protocol Level and the member
#: that reads it, resolved in :meth:`MQTT._member_of_version` rather than imported, so
#: its first import holds :data:`~pcapkit.utilities.importlib.import_lock`
#: (:issue:`2771`).
_MEMBERS = (
    (4, ModuleDescriptor('pcapkit.protocols.application.mqttv311.protocol', 'MQTTv311')),
    (5, ModuleDescriptor('pcapkit.protocols.application.mqttv5.protocol', 'MQTTv5')),
)  # type: tuple[tuple[int, ModuleDescriptor[MQTT]], ...]


class MQTTContext(ProtocolContext):
    """The MQTT version of the packets that do not carry it.

    Only a CONNECT packet carries its Protocol Level, and the packets after it on
    its connection read as that version. A capture need not hold the CONNECT, and
    one context covers every connection of a parse or an extraction, so the
    version is the caller's to give: the octets pick the member wherever they
    tell the versions apart (:class:`MQTT`), and this context only where they do
    not.

    Args:
        version: Protocol Level of the packets, 4 for MQTT 3.1.1 and 5 for MQTT
            5.0.

    Raises:
        ProtocolError: If ``version`` is not 4 or 5, or is no :obj:`int`.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def version(self) -> 'int':
        """Protocol Level of the packets, 4 or 5."""
        return self.__version__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["MQTTv311"], Literal["MQTTv5"]]':
        """Index ID of the protocol this context applies to: either member's."""
        return ('MQTTv311', 'MQTTv5')

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, version: 'int') -> 'None':
        if isinstance(version, bool) or not isinstance(version, int) or version not in MQTT_LEVELS:
            raise ProtocolError(f'MQTT: invalid version: {version!r}')
        self.__version__ = int(version)

    def __repr__(self) -> 'str':
        return f'{type(self).__name__}({self.__version__})'


class MQTT(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements all protocols in the MQTT family.

    - MQTT Version 3.1.1
      (:class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311`) [`MQTT
      Version 3.1.1`_]
    - MQTT Version 5.0 (:class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`)
      [`MQTT Version 5.0`_]

    It is abstract, as :class:`~pcapkit.protocols.application.stp.protocol.STP` is,
    and takes the same shape (:ref:`protocol-family-dispatch`): ``version`` names
    the member; without it, octets give the one the module lists, and fields are
    refused (:issue:`2574`). :meth:`from_data` reads the ``version`` of its data.
    Both members share its header schema, the Control Packet's octets, which
    :func:`~pcapkit.protocols.application.mqtt.schema.mqtt_packet_length` delimits.
    See :meth:`__new__`.

    Note:
        The subpackage does not track the dispatch tier. MQTT is dispatched from
        :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
        at port 1883; it carries a client's messages to and from its server rather
        than relaying packets, so it is a *user* of the stack, as
        :rfc:`1122#section-1.1.3` places such services.

    .. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
    .. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

    """

    #: ``version``, which names the member and which :meth:`make` does not take, as
    #: a construction keyword (:issue:`2840`).
    __keywords__ = frozenset({'version'})

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its Control Packet."""
        return len(self.__header__.data)  # type: ignore[attr-defined]

    #: NOTE: On the base, as STP's is, so a consumer finds ``mqtt`` whichever
    #: member read the packet.
    @property
    def info_name(self) -> 'Literal["mqtt"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'mqtt'

    @property
    def type(self) -> 'Enum_PacketType':
        """MQTT Control Packet type."""
        return self._info.type  # type: ignore[attr-defined]

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["MQTTv311"], Literal["MQTTv5"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, each member's name, as
            :meth:`OSPF.id <pcapkit.protocols.application.ospf.protocol.OSPF.id>`
            lists its own; each member narrows it to its own name.

        """
        return ('MQTTv311', 'MQTTv5')

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on this class, an instance of the member the
            ``version`` of ``data`` names.

        Raises:
            ProtocolError: If, on this class, ``data`` carries no ``version`` or
                one no member reads.

        """
        if cls is not MQTT:
            return super().from_data(data, **kwargs)
        member = cls._member_of_version(data.get('version'))
        return cast('Self', member.from_data(data, **kwargs))

    @classmethod
    def index_member(cls) -> 'AppType_TCP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`TCP.mqtt_1883 <pcapkit.const.reg.apptype.tcp.TCP.mqtt_1883>`,
            TCP port 1883, which every member inherits and
            :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _TCP.klass.mqtt_1883  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object: the fixed header of a
        Control Packet with nothing after it, as PINGREQ is."""
        return MQTT_HEADER_MIN

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[4, 5]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[4, 5]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[4, 5]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Protocol Level of the member, ``4`` or ``5``: the member
                :meth:`__new__` picks, which must be this class's own.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        Raises:
            ProtocolError: If ``version`` names no member, or is not this class's
                own version: that of the member it is or derives from, which a
                subclass outside the members does not have.

        """
        if file is NO_VALUE:
            if version is not None:
                fields['version'] = version
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._construction_member({'version': version})
        # NOTE: ``_parse``, as the base's ``__init__`` takes no ``version`` (#2840).
        self._parse(file, length, fields, layer=layer, protocol=protocol, context=context)

    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'MQTT':
        """Create the member a parse or a construction of this class describes.

        The ``version`` keyword names the member. Without it, the octets give the
        member :meth:`_version_of` finds, and fields are refused. That member's
        ``__init__`` then runs with the same arguments. A subclass of this class is
        created as itself.

        Args:
            file: Source packet stream, read here without being consumed;
                omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: On this class, if ``version`` names no member; if,
                without it, the octets name none, or name no version and the
                ``context`` holds no :class:`MQTTContext`; or if fields come
                without it.

        """
        if cls is not MQTT:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        file = cast('Optional[IO[bytes] | bytes]', file)
        if file is None:
            raise _nothing_to_parse(MQTT)
        version = kwargs.get('version')
        if version is None:
            size = MQTT_HEAD_MAX if length is None else min(length, MQTT_HEAD_MAX)
            if isinstance(file, bytes):
                head = file[:size]
            else:
                offset = file.tell()
                head = file.read(size)
                file.seek(offset)
            version = cls._version_of(head, kwargs.get('context'))
        member = cls._member_of_version(version)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[MQTT]':
        """The member that reads a ``version`` of the Protocol Level.

        Args:
            version: Protocol Level.

        Returns:
            :class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311` for
            ``4`` and :class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`
            for ``5``.

        Raises:
            ProtocolError: For any other ``version``, or one that is no :obj:`int`, as
                a :obj:`bool` or a :obj:`float` is even where it equals one.

        """
        if isinstance(version, int) and not isinstance(version, bool):
            for number, member in _MEMBERS:
                if version == number:
                    return member.klass
        raise ProtocolError(f'MQTT: invalid version: {version!r}')

    @classmethod
    def _version_of(cls, head: 'bytes', context: 'Any') -> 'int':
        """The Protocol Level of the Control Packet ``head`` opens, as the module lists the cases.

        Args:
            head: Up to :data:`~pcapkit.protocols.application.mqtt.const.MQTT_HEAD_MAX`
                octets of the packet, enough for a CONNECT's Protocol Level.
            context: The ``context`` of the parse, searched for an
                :class:`MQTTContext` where the octets name no version.

        Returns:
            The Protocol Level, which :meth:`_member_of_version` then checks.

        Raises:
            ProtocolError: If ``head`` is shorter than a fixed header, its packet
                type is 0, which both versions forbid, or its Remaining Length
                does not decode; if a CONNECT packet's Protocol Name is not
                ``MQTT``; or if the octets name no version and ``context``
                holds no :class:`MQTTContext`.

        """
        if len(head) < MQTT_HEADER_MIN:
            raise ProtocolError(f'MQTT: no fixed header in a packet shorter than {MQTT_HEADER_MIN} octets')
        type_ = Enum_PacketType.get(head[0] >> 4)
        if type_ == 0:
            raise ProtocolError('MQTT: invalid packet type: 0, forbidden')
        decoded = mqtt_variable_integer(head, 1)
        if decoded is None and len(head) - 1 < MQTT_VARIABLE_INTEGER_OCTETS:
            raise ProtocolError('MQTT: invalid Remaining Length: the packet ends before its last octet')
        if decoded is None:
            raise ProtocolError('MQTT: invalid Remaining Length: not terminated within four octets')
        remaining, offset = decoded

        if type_ == Enum_PacketType.CONNECT:
            name = len(MQTT_PROTOCOL_NAME).to_bytes(2, 'big') + MQTT_PROTOCOL_NAME
            if head[offset:offset + len(name)] != name or len(head) <= offset + len(name):
                raise ProtocolError('MQTT: invalid CONNECT: no Protocol Name MQTT and Protocol Level')
            return head[offset + len(name)]
        if type_ == Enum_PacketType.AUTH:
            return 5
        if type_ in (Enum_PacketType.CONNACK, Enum_PacketType.UNSUBACK):
            return 4 if remaining == 2 else 5
        if (type_ in (Enum_PacketType.PUBACK, Enum_PacketType.PUBREC, Enum_PacketType.PUBREL,
                      Enum_PacketType.PUBCOMP) and remaining > 2) \
                or (type_ == Enum_PacketType.DISCONNECT and remaining > 0):
            return 5

        found = ContextRegistry.make(context).match(cls.id(), MQTTContext)
        if found is None:
            raise ProtocolError(f'MQTT: no version in a {type_.name} packet; give an MQTTContext '
                                'rather than guess')
        return found.version

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The member :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On this class, the member ``version`` names; on another, the class itself,
        of which ``version`` must name the member it is or derives from.
        ``version`` is taken out of ``fields``, as the member's :meth:`make` does
        not read it: each member writes its own Protocol Level.

        Args:
            fields: Construction keywords.

        Returns:
            The member, or the class itself.

        Raises:
            ProtocolError: If, on this class, ``version`` is missing; if it names
                no member; or if it is not the class's own version, which a
                subclass outside the members does not have.

        """
        version = fields.pop('version', None)
        klass = cls  # type: Type[MQTT]
        if cls is MQTT:
            if version is None:
                raise ProtocolError('MQTT: no version to build with; pass version=4 or version=5')
            klass = cls._member_of_version(version)
        if version is not None and not issubclass(klass, cls._member_of_version(version)):
            if not issubclass(klass, tuple(member.klass for _, member in _MEMBERS)):
                raise ProtocolError(f'{klass.__name__}: no version of its own to match '
                                    f'version={version!r}')
            raise ProtocolError(f'{klass.__name__}: version={version!r} names another member')
        return cast('Type[Self]', klass)

    def _read_fixed_header(self, data: 'bytes') -> 'tuple[Enum_PacketType, int, int, int]':
        """Read the fixed header of the Control Packet ``data`` holds.

        Args:
            data: Octets of the packet.

        Returns:
            Its packet type, its flags, the octets of its Remaining Length, and the
            offset of its variable header.

        Raises:
            ProtocolError: If ``data`` is shorter than a fixed header, or its
                Remaining Length does not decode or is not the octets after it.

        """
        if len(data) < MQTT_HEADER_MIN:
            raise ProtocolError(f'{self.alias}: invalid packet: {len(data)} octet(s), short of a fixed header')
        remaining, offset = self._read_variable_integer(data, 1, 'Remaining Length')
        if offset + remaining != len(data):
            raise ProtocolError(f'{self.alias}: invalid Remaining Length: {remaining}, where '
                                f'{len(data) - offset} octet(s) follow')
        return Enum_PacketType.get(data[0] >> 4), data[0] & 0x0F, offset - 1, offset

    def _make_fixed_header(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes',
                           width: 'Optional[int]' = None) -> 'bytes':
        """Make a Control Packet of its fixed header and ``body``.

        Args:
            type_: Packet type.
            flags: Its four flag bits.
            body: Its variable header and payload, which the Remaining Length counts.
            width: Octets of the Remaining Length, as for
                :meth:`_make_variable_integer`.

        Returns:
            The packet.

        Raises:
            ProtocolError: If ``body`` is longer than a Remaining Length counts, or
                ``width`` does not fit it.

        """
        return (bytes([int(type_) << 4 | flags])
                + self._make_variable_integer(len(body), 'Remaining Length', width) + body)

    def _read_variable_integer(self, data: 'bytes', offset: 'int', name: 'str',
                               site: 'str' = 'variable_integer') -> 'tuple[int, int]':
        """Read the Variable Byte Integer at ``offset`` of ``data``.

        One of more octets than its value needs breaks a format rule, Table 2.4 of
        MQTT 3.1.1 and section 1.5.5 of MQTT 5.0, which the reader reads past.

        Args:
            data: Octets of the packet.
            offset: Where the integer starts.
            name: The field, for the error.
            site: The mimic site of the rule, for :meth:`_mimic`.

        Returns:
            Its value and the offset after it.

        Raises:
            ProtocolError: If the packet ends before it does or its fourth octet
                still says another follows.

        """
        decoded = mqtt_variable_integer(data, offset)
        if decoded is None and len(data) - offset < MQTT_VARIABLE_INTEGER_OCTETS:
            raise ProtocolError(f'{self.alias}: invalid {name}: the packet ends before its last octet')
        if decoded is None:
            raise ProtocolError(f'{self.alias}: invalid {name}: not terminated within four octets')
        value, end = decoded
        if end - offset > 1 and data[end - 1] == 0:
            nonconforming(f'{self.alias}: invalid {name}: {end - offset} octets for {value}, not the fewest',
                          mimic=self._mimic(site))
        return value, end

    def _make_variable_integer(self, value: 'Any', name: 'str', width: 'Optional[int]' = None) -> 'bytes':
        """Make a Variable Byte Integer, in ``width`` octets.

        Args:
            value: Its value.
            name: The field, for the error.
            width: Its octets, from the fewest its value takes to four, the more
                as continuation octets of zero; :obj:`None` for the fewest.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``value`` is no :obj:`int` from 0 to 268,435,455, or
                ``width`` no :obj:`int` it fits.

        """
        number = rest = self._make_uint(value, bits=MQTT_VARIABLE_INTEGER_MAX.bit_length(), name=name)
        octets = bytearray()
        while True:
            rest, octet = rest >> 7, rest & 0x7F
            if not rest:
                octets.append(octet)
                break
            octets.append(octet | 0x80)
        if width is None:
            return bytes(octets)
        if (not isinstance(width, int) or isinstance(width, bool)
                or not len(octets) <= width <= MQTT_VARIABLE_INTEGER_OCTETS):
            raise ProtocolError(f'{self.alias}: invalid {name} width: {width!r}, not {len(octets)} to '
                                f'{MQTT_VARIABLE_INTEGER_OCTETS} octets for {number}')
        padding = width - len(octets)
        if not padding:
            return bytes(octets)
        octets[-1] |= 0x80
        return bytes(octets) + b'\x80' * (padding - 1) + b'\x00'

    def _read_integer(self, data: 'bytes', offset: 'int', size: 'int', name: 'str') -> 'tuple[int, int]':
        """Read the ``size``-octet big-endian integer at ``offset`` of ``data``.

        Args:
            data: Octets of the packet.
            offset: Where the integer starts.
            size: Its octets.
            name: The field, for the error.

        Returns:
            Its value and the offset after it.

        Raises:
            ProtocolError: If the packet ends before it does.

        """
        end = offset + size
        if end > len(data):
            raise ProtocolError(f'{self.alias}: invalid {name}: the packet ends {end - len(data)} octet(s) short')
        return int.from_bytes(data[offset:end], 'big'), end

    def _read_binary_data(self, data: 'bytes', offset: 'int', name: 'str') -> 'tuple[bytes, int]':
        """Read the Binary Data or UTF-8 Encoded String at ``offset`` of ``data``.

        Both are a two-octet length and that many octets (section 1.5.3 of MQTT
        3.1.1, sections 1.5.4 and 1.5.6 of MQTT 5.0); :meth:`_decode_utf8`
        decodes a string.

        Args:
            data: Octets of the packet.
            offset: Where the length starts.
            name: The field, for the error.

        Returns:
            Its octets and the offset after them.

        Raises:
            ProtocolError: If the packet ends before they do.

        """
        size, start = self._read_integer(data, offset, 2, f'{name} length')
        if start + size > len(data):
            raise ProtocolError(f'{self.alias}: invalid {name} length: {size}, where '
                                f'{len(data) - start} octet(s) follow')
        return data[start:start + size], start + size

    def _make_binary_data(self, value: 'Any', name: 'str') -> 'bytes':
        """Make Binary Data, its length and its octets.

        Args:
            value: Its octets.
            name: The field, for the error.

        Returns:
            Its octets, after their two-octet length.

        Raises:
            ProtocolError: If ``value`` is neither :class:`bytes` nor a
                :class:`bytearray`, or is longer than 65,535 octets.

        """
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid {name}: must be bytes or bytearray, not {value!r}')
        if len(value) > MQTT_STRING_MAX:
            raise ProtocolError(f'{self.alias}: invalid {name}: {len(value)} octets, more than {MQTT_STRING_MAX}')
        return len(value).to_bytes(2, 'big') + bytes(value)

    def _decode_utf8(self, octets: 'bytes', name: 'str') -> 'str | bytes':
        """Decode a UTF-8 Encoded String, keeping one that is not well-formed as :class:`bytes`.

        Its characters must be well-formed UTF-8 and exclude U+0000 (section 1.5.3
        of MQTT 3.1.1, section 1.5.4 of MQTT 5.0).

        Args:
            octets: Its octets.
            name: The field, for the warning.

        Returns:
            The string, or ``octets`` where they are not well-formed UTF-8.

        """
        try:
            text = octets.decode('utf-8')
        except UnicodeDecodeError:
            nonconforming(f'{self.alias}: invalid {name}: not well-formed UTF-8', mimic=self._mimic('value'))
            return octets
        if '\x00' in text:
            nonconforming(f'{self.alias}: invalid {name}: holds U+0000', mimic=self._mimic('value'))
        return text

    def _make_utf8(self, value: 'Any', name: 'str') -> 'bytes':
        """Make a UTF-8 Encoded String; :class:`bytes` are written verbatim.

        Args:
            value: The string, a :obj:`str` encoded as UTF-8.
            name: The field, for the error.

        Returns:
            Its octets, after their two-octet length.

        Raises:
            ProtocolError: If ``value`` is of another type, a :obj:`str` UTF-8
                cannot encode, or longer than 65,535 octets.

        """
        if isinstance(value, str):
            try:
                value = value.encode('utf-8')
            except UnicodeError as error:
                raise ProtocolError(f'{self.alias}: cannot encode {name} {value!r} as UTF-8') from error
        elif not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid {name}: must be a str, bytes or bytearray, not {value!r}')
        return self._make_binary_data(value, name)

    def _read_length(self, type_: 'Enum_PacketType', body: 'bytes', size: 'int') -> 'None':
        """Check that a packet of a fixed layout has the Remaining Length it fixes.

        Args:
            type_: Packet type.
            body: The octets after its fixed header.
            size: The Remaining Length its layout fixes.

        Raises:
            ProtocolError: If ``body`` is not ``size`` octets.

        """
        if len(body) != size:
            raise ProtocolError(f'{self.alias}: invalid {type_.name} Remaining Length: {len(body)}, not {size}')

    def _read_end(self, type_: 'Enum_PacketType', body: 'bytes', offset: 'int') -> 'None':
        """Check that a packet ends with its last field.

        Args:
            type_: Packet type.
            body: The octets after its fixed header.
            offset: The offset after its last field.

        Raises:
            ProtocolError: If octets follow it.

        """
        if offset != len(body):
            raise ProtocolError(f'{self.alias}: invalid {type_.name}: {len(body) - offset} octet(s) after its '
                                'last field')

    def _make_packet_id(self, type_: 'Enum_PacketType', packet_id: 'Optional[int]') -> 'bytes':
        """Make a Packet Identifier.

        Args:
            type_: Packet type.
            packet_id: Packet Identifier.

        Returns:
            Its two octets.

        Raises:
            ProtocolError: If ``packet_id`` is missing, or no :obj:`int` of 16 bits.

        """
        if packet_id is None:
            raise ProtocolError(f'{self.alias}: no Packet Identifier for {type_.name}; pass packet_id')
        return self._make_uint(packet_id, bits=16, name='Packet Identifier').to_bytes(2, 'big')

    def _make_entries(self, value: 'Any', name: 'str') -> 'tuple[Any, ...]':
        """Take the entries of a list field.

        Args:
            value: The field given.
            name: Its keyword, for the error.

        Returns:
            Its entries.

        Raises:
            ProtocolError: If ``value`` is a :obj:`str`, :class:`bytes` or no
                iterable.

        """
        if isinstance(value, (str, bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid {name}: must be an iterable of entries, not {value!r}')
        try:
            return tuple(value)
        except TypeError as error:
            raise ProtocolError(f'{self.alias}: invalid {name}: must be an iterable of entries, '
                                f'not {value!r}') from error

    def _make_bytes(self, value: 'Any', name: 'str') -> 'bytes':
        """Check that ``value`` is octets.

        Args:
            value: Value to check.
            name: What it is, for the error.

        Returns:
            ``value`` as :class:`bytes`.

        Raises:
            ProtocolError: If ``value`` is neither :class:`bytes` nor a
                :class:`bytearray`.

        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        raise ProtocolError(f'{self.alias}: invalid {name}: must be bytes or bytearray, not {value!r}')

    def _make_flags(self, type_: 'Enum_PacketType', flags: 'Any') -> 'int':
        """Make the fixed-header flags of a packet other than PUBLISH.

        Args:
            type_: Packet type.
            flags: Its four flag bits; :obj:`None` for those Table 2.2 of MQTT
                3.1.1 and Table 2-2 of MQTT 5.0 give it.

        Returns:
            The flags.

        Raises:
            ProtocolError: If ``flags`` is no :obj:`int` of four bits.

        """
        if flags is None:
            return 0b0010 if type_ in MQTT_FLAGS_0010 else 0
        return self._make_uint(flags, bits=4, name='flags')

    def _check_flags(self, type_: 'Enum_PacketType', flags: 'int') -> 'None':
        """Check the fixed-header flags of a packet other than PUBLISH, which Table 2.2
        of MQTT 3.1.1 and Table 2-2 of MQTT 5.0 fix.

        Args:
            type_: Packet type.
            flags: Its four flag bits.

        """
        expected = 0b0010 if type_ in MQTT_FLAGS_0010 else 0
        if flags != expected:
            nonconforming(f'{self.alias}: invalid {type_.name} flags: {flags:04b}, not {expected:04b}',
                          mimic=self._mimic('value'))

    def _check_publish_flags(self, dup: 'bool', qos: 'int') -> 'None':
        """Check a PUBLISH packet's DUP flag and QoS: no QoS 3, and no DUP at QoS 0
        (section 3.3.1 of MQTT 3.1.1 and of MQTT 5.0).

        Args:
            dup: DUP flag.
            qos: QoS level.

        """
        if qos == 3:
            nonconforming(f'{self.alias}: invalid PUBLISH QoS: 3, reserved', mimic=self._mimic('publish_qos'))
        if dup and not qos:
            nonconforming(f'{self.alias}: invalid PUBLISH: DUP flag set at QoS 0', mimic=self._mimic('value'))

    def _check_packet_id(self, type_: 'Enum_PacketType', packet_id: 'int') -> 'None':
        """Check a Packet Identifier, which must be non-zero (section 2.3.1 of MQTT
        3.1.1, section 2.2.1 of MQTT 5.0).

        Args:
            type_: Packet type.
            packet_id: Packet Identifier.

        """
        if not packet_id:
            nonconforming(f'{self.alias}: invalid {type_.name} Packet Identifier: 0', mimic=self._mimic('value'))

    def _check_connect_flags(self, flags: 'int') -> 'None':
        """Check a CONNECT packet's Connect Flags, as section 3.1.2 of MQTT 3.1.1 and of
        MQTT 5.0 both have them.

        The reserved flag is zero, Will QoS and Will Retain are zero without the Will
        Flag, and Will QoS is not 3.

        Args:
            flags: Connect Flags.

        """
        mimic = self._mimic('value')
        if flags & 0x01:
            nonconforming(f'{self.alias}: invalid CONNECT: reserved flag set', mimic=mimic)
        if not flags & 0x04 and flags & 0x38:
            nonconforming(f'{self.alias}: invalid CONNECT: Will QoS or Will Retain set without the Will Flag',
                          mimic=mimic)
        if flags >> 3 & 0x03 == 3:
            nonconforming(f'{self.alias}: invalid Will QoS: 3, reserved', mimic=mimic)

    def _check_acknowledge_flags(self, flags: 'int', code: 'int') -> 'None':
        """Check a CONNACK packet's Connect Acknowledge Flags: their reserved bits are
        zero, and Session Present is with a zero code alone (section 3.2.2 of MQTT
        3.1.1 and of MQTT 5.0).

        Args:
            flags: Connect Acknowledge Flags.
            code: Connect Return code or Connect Reason Code.

        """
        mimic = self._mimic('value')
        if flags & 0xFE:
            nonconforming(f'{self.alias}: invalid CONNACK: reserved flag set', mimic=mimic)
        if flags & 0x01 and code:
            nonconforming(f'{self.alias}: invalid CONNACK: Session Present with code {code}', mimic=mimic)

    def _check_entries(self, type_: 'Enum_PacketType', count: 'int') -> 'None':
        """Check that a SUBSCRIBE or UNSUBSCRIBE packet holds a Topic Filter (sections
        3.8.3 and 3.10.3 of MQTT 3.1.1 and of MQTT 5.0).

        Args:
            type_: Packet type.
            count: Its Topic Filters.

        """
        if not count:
            nonconforming(f'{self.alias}: invalid {type_.name}: no Topic Filter', mimic=self._mimic('value'))

    def _check_topic_name(self, topic: 'bytes', name: 'str', *, empty: 'bool' = False) -> 'None':
        """Check a Topic Name: at least one character, and no wildcard (sections
        4.7.1 and 4.7.3 of MQTT 3.1.1 and of MQTT 5.0).

        Args:
            topic: Its octets.
            name: The field, for the warning.
            empty: Whether it may be empty, as a PUBLISH packet's may with a Topic
                Alias in MQTT 5.0.

        """
        if not topic and not empty:
            nonconforming(f'{self.alias}: invalid {name}: empty', mimic=self._mimic('empty'))
        if MQTT_WILDCARDS.intersection(topic):
            nonconforming(f'{self.alias}: invalid {name}: holds a wildcard character', mimic=self._mimic('value'))

    def _check_topic_filter(self, topic: 'bytes') -> 'None':
        """Check a Topic Filter: at least one character, ``+`` a whole level, and
        ``#`` a whole level and the last (sections 4.7.1 and 4.7.3 of MQTT 3.1.1 and
        of MQTT 5.0).

        Args:
            topic: Its octets.

        """
        if not topic:
            nonconforming(f'{self.alias}: invalid Topic Filter: empty', mimic=self._mimic('empty'))
            return
        levels = topic.split(b'/')
        text = topic.decode('utf-8', 'backslashreplace')
        for index, level in enumerate(levels):
            if (b'+' in level and level != b'+') or (b'#' in level and (level != b'#' or index < len(levels) - 1)):
                nonconforming(f'{self.alias}: invalid Topic Filter: {text!r} misplaces a wildcard character',
                              mimic=self._mimic('value'))
                return

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor: a further Control Packet, or the rest undissected.

        A TCP segment may carry several Control Packets. So the ``-1`` remainder is
        dissected as this class when a whole packet opens it (see
        :func:`~pcapkit.protocols.application.mqtt.schema.mqtt_packet_length`), as
        :meth:`SSH._import_next_layer
        <pcapkit.protocols.application.ssh.protocol.SSH._import_next_layer>` reads a
        further binary packet, and is otherwise kept as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
        :meth:`Application._import_next_layer
        <pcapkit.protocols.application.application.Application._import_next_layer>`
        keeps it.

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest of the segment) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class for a further packet, or as
            :meth:`Application._import_next_layer
            <pcapkit.protocols.application.application.Application._import_next_layer>`
            returns otherwise.

        """
        if proto == -1 and not self._sigterm and mqtt_packet_length(self._get_payload()[:length]) is not None:
            return self._import_next_packet(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return super()._import_next_layer(proto, length, packet=packet)

    @beholder  # type: ignore[arg-type]
    def _import_next_packet(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                            packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import the further packet :meth:`_import_next_layer` found.

        Arguments:
            proto: next layer protocol index, the ``-1`` sentinel
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class, or of :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
            carrying the parser's ``error`` when
            :func:`~pcapkit.corekit.decorators.beholder` replaces a packet that
            fails to parse.

        """
        file_ = self._get_payload()
        return self._parse_next_layer(type(self), file_, len(file_) if length is None else length,
                                      alias=proto, packet=packet, layer=self._exlayer,
                                      protocol=self._exproto, context=self._exctx)

    if TYPE_CHECKING:
        @staticmethod
        def _mimic(site: 'str') -> 'Optional[Literal["accept"]]':
            """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
            value breaking the rule ``site`` names; each member defines it."""
