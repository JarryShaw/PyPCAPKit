# -*- coding: utf-8 -*-
"""BGPv1 - Border Gateway Protocol, BGP-1
============================================

.. module:: pcapkit.protocols.application.bgpv1.protocol

:mod:`pcapkit.protocols.application.bgpv1.protocol` contains
:class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`, which implements the
extractor for the Border Gateway Protocol [*]_ message of :rfc:`1105`, BGP-1, a
member of the :class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, at
TCP port 179 (:rfc:`1105#section-1`). The message header is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``bgp.marker``             Marker
   ------ ----- -------------------------- ------------------------------------
   2         16 ``bgp.length``             Length of the message
   ------ ----- -------------------------- ------------------------------------
   4         32 ``bgp.version``            Version
   ------ ----- -------------------------- ------------------------------------
   5         40 ``bgp.type``               Type
   ------ ----- -------------------------- ------------------------------------
   6         48 ``bgp.hold_time``          Hold Time
   ------ ----- -------------------------- ------------------------------------
   8         64 ``bgp.message``            Message, by Type
   ====== ===== ========================== ====================================

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol

.. versionadded:: 1.13.0

"""
import ipaddress
from collections.abc import Mapping
from typing import TYPE_CHECKING

from pcapkit.const.bgpv1.message_type import MessageType as Enum_MessageType
from pcapkit.const.bgpv1.opcode import Opcode as Enum_Opcode
from pcapkit.const.bgpv1.update_error import UpdateError as Enum_UpdateError
from pcapkit.protocols.application.bgp.const import (BGPV1_DIRECTIONS, BGPV1_HEADER_LENGTH,
                                                     BGPV1_HOP_LENGTH, BGPV1_MARKER,
                                                     BGPV1_MAX_LENGTH, BGPV1_MINIMUM,
                                                     BGPV1_NOTIFICATION_DATA, BGPV1_ROUTE_LENGTH)
from pcapkit.protocols.application.bgp.protocol import BGP
from pcapkit.protocols.application.bgpv1.data import BGPv1 as Data_BGPv1
from pcapkit.protocols.application.bgpv1.data import Hop as Data_Hop
from pcapkit.protocols.application.bgpv1.data import Notification as Data_Notification
from pcapkit.protocols.application.bgpv1.data import Open as Data_Open
from pcapkit.protocols.application.bgpv1.data import Route as Data_Route
from pcapkit.protocols.application.bgpv1.data import Update as Data_Update
from pcapkit.protocols.application.bgpv1.schema import BGPv1 as Schema_BGPv1
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.application.bgp.data import Message as Data_Message
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['BGPv1']


class BGPv1(BGP[Data_BGPv1, Schema_BGPv1],
            schema=Schema_BGPv1, data=Data_BGPv1):
    """This class implements the Border Gateway Protocol of :rfc:`1105`, BGP-1.

    A message is its header, the Marker, Length, Version, Type and Hold Time, then
    the octets its Length leaves (:rfc:`1105#section-3.1`): an OPEN
    (:rfc:`1105#section-3.2`), an UPDATE (:rfc:`1105#section-3.4`) and a
    NOTIFICATION (:rfc:`1105#section-3.5`) read by their fields, none for a
    KEEPALIVE and an OPEN CONFIRM (:rfc:`1105#section-3.6`,
    :rfc:`1105#section-3.3`), and any other Type kept as raw octets. A Length
    below 8, a message shorter on the wire than its Length or than the fixed
    fields of its Type, a Version other than 1, an AS path or networks running
    past the message, and an update error without its subcode are refused, as no
    layout is known past them. A message the capture cut short inside a frame is
    read as :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` reads
    one (:issue:`3842`).

    A message breaking one of these format and value rules warns on a parse and
    is refused on a construction, as :ref:`rfc-conformance` has it:

    * a Marker not all ones, a Length over 1024, that of a KEEPALIVE or an OPEN
      CONFIRM other than 8, and a Type other than 1 to 5
      (:rfc:`1105#section-3.1`, :rfc:`1105#section-3.3`, :rfc:`1105#section-3.6`);
    * in an OPEN, a Link Type other than 0 to 3, and Authentication Data after an
      Authentication Code of zero (:rfc:`1105#section-3.2`);
    * in an UPDATE, a Gateway that is no host address, an AS count of zero, a
      Direction other than 1 to 5, an EGP_LINK or INCOMPLETE before the end of
      the AS path, an AS appearing twice in it, a Net Count leaving another
      number of octets than its networks take, kept as raw octets, and a Network
      that is no network number (:rfc:`1105#section-5`);
    * in a NOTIFICATION, an Opcode other than 1 to 10, an update error's subcode
      other than 1 to 8, and Data of another length than its Opcode gives
      (:rfc:`1105#section-3.5`).

    A non-zero Authentication Code warns on a construction too, as on BGPv2. No
    engine reads BGP-1, so under :envvar:`PCAPKIT_MIMIC` each reads as unset, as
    :ref:`mimic-mode-bgp` tabulates.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Border Gateway Protocol"]':
        """Name of current protocol."""
        return 'Border Gateway Protocol'

    @property
    def alias(self) -> 'Literal["BGP-1"]':
        """Acronym of current protocol, as the family numbers its versions."""
        return 'BGP-1'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole message."""
        return self._info.length

    @property
    def type(self) -> 'Enum_MessageType':
        """Type of current message."""
        return self._info.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["BGP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's name, ``BGP``, as
            :rfc:`1105` names it.

        """
        return ('BGP',)

    def read(self, length: 'Optional[int]' = None, *, chained: 'bool' = False,  # pylint: disable=arguments-differ
             **kwargs: 'Any') -> 'Data_BGPv1':  # pylint: disable=unused-argument
        """Read Border Gateway Protocol, BGP-1.

        Structure of BGP-1 message header [:rfc:`1105`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Marker                |          Length                |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Version   |     Type      |        Hold Time               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            chained: Whether the message follows another in its segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is one the class docstring refuses; on
                a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a rebuild as on a parse.

        """
        if length is None:
            length = len(self)
        schema = self.__header__
        cut = self._check_bgp_header(schema, length, BGPV1_MINIMUM, header=BGPV1_HEADER_LENGTH)
        if schema.version != 1:
            # NOTE: Another Version names another layout (#3234).
            raise ProtocolError(f'{self.alias}: unsupported version: {schema.version}')

        type_ = schema.type
        if schema.marker != BGPV1_MARKER:
            nonconforming(f'{self.alias}: invalid marker: {schema.marker.hex()}')
        if type_.name == 'Unassigned':
            nonconforming(f'{self.alias}: invalid message type: {int(type_)}')
        if schema.length > BGPV1_MAX_LENGTH or (type_ in (Enum_MessageType.KEEPALIVE, Enum_MessageType.OPEN_CONFIRM)
                                                and schema.length != BGPV1_HEADER_LENGTH):
            nonconforming(f'{self.alias}: [Type {int(type_)}] invalid length: {schema.length}')

        readers = {
            Enum_MessageType.OPEN: self._read_open,
            Enum_MessageType.UPDATE: self._read_update,
            Enum_MessageType.NOTIFICATION: self._read_notification,
        }  # type: dict[int, Callable[[bytes], Data_Message]]
        reader = readers.get(type_)
        bgp = Data_BGPv1(
            marker=schema.marker,
            length=schema.length,
            version=schema.version,
            type=type_,
            hold_time=schema.hold_time,
            message=schema.message if cut is not None or reader is None else reader(schema.message),
        )
        # NOTE: The rest of the segment may open with a further message (#2536).
        return self._decode_next_layer(bgp, -1, length - schema.length)

    def make(self, *,
             marker: 'bytes' = BGPV1_MARKER,
             total_length: 'Optional[int]' = None,
             type: 'Enum_MessageType | int' = Enum_MessageType.KEEPALIVE,  # pylint: disable=redefined-builtin
             hold_time: 'int' = 0,
             message: 'Optional[bytes | Data_Message | Mapping[str, Any]]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_BGPv1':  # pylint: disable=unused-argument
        """Make (construct) packet data, of Version 1.

        Args:
            marker: Marker, of 2 octets.
            total_length: Length field, the header included; the length of the
                message when :data:`None`, which it has to be when given.
            type: Type.
            hold_time: Hold Time, in seconds.
            message: The message past the header: raw octets, or the data model
                of its Type's format or a mapping of its fields; omitted
                (:data:`None`), the Type's own default is built, as for ``{}``.
            payload: Octets after the message, e.g. the next one in the segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type``, or a code among the fields, is a name or
                a value its field cannot carry; if ``marker`` is not of 2 octets;
                if ``message`` is none of the forms above, or a field of it does
                not fit or is not its own; or if ``total_length`` is not the
                length of the message.
            UnexpectedKeyword: If ``message``, or a mapping nested in it, holds a
                key its builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are checked by :meth:`read`, as
            :meth:`BGPv2.make <pcapkit.protocols.application.bgpv2.protocol.BGPv2.make>`
            has it.

        """
        marker = self._make_octets(marker, size=2, name='marker')
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        hold_time = self._make_uint(hold_time, bits=16, name='hold time')
        if message is None:
            message = {}
        if isinstance(message, (bytes, bytearray)):
            body = bytes(message)
        elif isinstance(message, Mapping):
            builder = {
                Enum_MessageType.OPEN: self._make_open,
                Enum_MessageType.UPDATE: self._make_update,
                Enum_MessageType.NOTIFICATION: self._make_notification,
            }.get(type_, self._make_classful_empty)  # type: Callable[[Any], bytes]
            with self._read_fields(message, builder, name=f'[Type {int(type_)}]') as fields:
                body = builder(fields)
        else:
            raise ProtocolError(f'{self.alias}: [Type {int(type_)}] invalid message: {message!r}')
        size = BGPV1_HEADER_LENGTH + len(body)
        length = self._make_uint(size if total_length is None else total_length, bits=16, name='length')
        if length != size:
            raise ProtocolError(f'{self.alias}: length {length} is not the {size} octet(s) of the message')
        return Schema_BGPv1(
            marker=marker,
            length=length,
            version=1,
            type=type_,
            hold_time=hold_time,
            message=body,
            payload=payload,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object, the header's."""
        return 8

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_BGPv1') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'marker': data.marker,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.length,
            'type': data.type,
            'hold_time': data.hold_time,
            'message': data.message,
            'payload': cls._make_payload(data),
        }

    def _read_open(self, data: 'bytes') -> 'Data_Open':
        """Read an OPEN message (:rfc:`1105#section-3.2`).

        Args:
            data: The octets past the header.

        Returns:
            Parsed message.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        link_type, code = data[2], data[3]
        if link_type > 3:
            nonconforming(f'{self.alias}: [Type 1] invalid link type: {link_type}')
        self._check_classful_open(code, data[4:])
        return Data_Open(my_as=int.from_bytes(data[:2], 'big'), link_type=link_type, authentication_code=code,
                         authentication_data=data[4:])

    def _make_open(self, data: 'Data_Open | Mapping[str, Any]') -> 'bytes':
        """Make an OPEN message.

        Args:
            data: Message fields, i.e. ``my_as``, ``link_type``,
                ``authentication_code`` and ``authentication_data``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit.

        """
        my_as = self._make_uint(data.get('my_as', 0), bits=16, name='[Type 1] My Autonomous System')
        link_type = self._make_uint(data.get('link_type', 0), bits=8, name='[Type 1] Link Type')
        code = self._make_uint(data.get('authentication_code', 0), bits=8, name='[Type 1] Authentication Code')
        auth = self._make_classful_octets(data.get('authentication_data', b''), '[Type 1] Authentication Data')
        return my_as.to_bytes(2, 'big') + bytes((link_type, code)) + auth

    def _read_update(self, data: 'bytes') -> 'Data_Update':
        """Read an UPDATE message (:rfc:`1105#section-3.4`).

        Args:
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If its AS path, or its Net Count, runs past the message.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        gateway = ipaddress.IPv4Address(data[:4])
        self._check_classful_address(gateway, '[Type 2] Gateway', network=False)
        count = data[4]
        if not count:
            nonconforming(f'{self.alias}: [Type 2] invalid AS count: 0')
        path = self._read_octets(data, 5, size=BGPV1_HOP_LENGTH * count, what='[Type 2] AS path')
        hops = tuple(Data_Hop(direction=path[pos],
                              as_number=int.from_bytes(path[pos + 1:pos + BGPV1_HOP_LENGTH], 'big'))
                     for pos in range(0, len(path), BGPV1_HOP_LENGTH))
        for index, hop in enumerate(hops):
            if hop.direction not in BGPV1_DIRECTIONS:
                nonconforming(f'{self.alias}: [Type 2] invalid direction code: {hop.direction}')
            elif hop.direction > 3 and index < len(hops) - 1:
                nonconforming(f'{self.alias}: [Type 2] direction {hop.direction} before the end of the AS path')
        numbers = [hop.as_number for hop in hops]
        for number in sorted({number for number in numbers if numbers.count(number) > 1}):
            nonconforming(f'{self.alias}: [Type 2] routing loop: AS {number} more than once')

        pos = 5 + len(path)
        nets = self._read_uint(data, pos, size=2, what='[Type 2] Net Count')
        rest = data[pos + 2:]
        if len(rest) != BGPV1_ROUTE_LENGTH * nets:
            nonconforming(f'{self.alias}: [Type 2] invalid Net Count: {nets} for {len(rest)} octet(s) of networks')
            return Data_Update(gateway=gateway, as_count=count, as_path=hops, net_count=nets, networks=rest)
        routes = tuple(Data_Route(network=ipaddress.IPv4Address(rest[at:at + 4]),
                                  metric=int.from_bytes(rest[at + 4:at + BGPV1_ROUTE_LENGTH], 'big'))
                       for at in range(0, len(rest), BGPV1_ROUTE_LENGTH))
        for route in routes:
            self._check_classful_address(route.network, '[Type 2] network', network=True)
        return Data_Update(gateway=gateway, as_count=count, as_path=hops, net_count=nets, networks=routes)

    def _make_update(self, data: 'Data_Update | Mapping[str, Any]') -> 'bytes':
        """Make an UPDATE message.

        Args:
            data: Message fields, i.e. ``gateway``, ``as_path``, of mappings of
                ``direction`` and ``as_number``, ``networks``, of mappings of
                ``network`` and ``metric`` or raw octets, and optionally
                ``as_count`` and ``net_count``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit, or ``as_count`` or
                ``net_count`` is not the number of pairs given.
            UnexpectedKeyword: If a pair holds a key its builder never reads
                (:issue:`3572`).

        """
        gateway = self._make_ipv4(data.get('gateway', 0), '[Type 2] Gateway')
        path = b''
        for hop in self._classful_items(data.get('as_path', ()), '[Type 2] AS path', entries=True):
            with self._read_fields(hop, self._make_update, name='[Type 2] AS path', model=Data_Hop) as fields:
                path += bytes((self._make_uint(fields.get('direction', 1), bits=8, name='[Type 2] direction'),))
                path += self._make_uint(fields.get('as_number', 0), bits=16,
                                        name='[Type 2] AS number').to_bytes(2, 'big')
        count = self._make_count(data.get('as_count'), len(path) // BGPV1_HOP_LENGTH, 'AS count', bits=8)
        networks = data.get('networks', ())
        if isinstance(networks, (bytes, bytearray)):
            nets, octets = len(networks) // BGPV1_ROUTE_LENGTH, bytes(networks)
        else:
            nets, octets = 0, b''
            for route in self._classful_items(networks, '[Type 2] networks', entries=True):
                with self._read_fields(route, self._make_update, name='[Type 2] networks', model=Data_Route) as fields:
                    octets += self._make_ipv4(fields.get('network', 0), '[Type 2] network')
                    octets += self._make_uint(fields.get('metric', 0), bits=16,
                                              name='[Type 2] metric').to_bytes(2, 'big')
                nets += 1
        nets = self._make_count(data.get('net_count'), nets, 'Net Count', bits=16,
                                strict=not isinstance(networks, (bytes, bytearray)))
        return gateway + bytes((count,)) + path + nets.to_bytes(2, 'big') + octets

    def _read_notification(self, data: 'bytes') -> 'Data_Notification':
        """Read a NOTIFICATION message (:rfc:`1105#section-3.5`).

        Args:
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If an update error ends inside its subcode.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        number = int.from_bytes(data[:2], 'big')
        opcode = Enum_Opcode.get(number)
        if opcode.name == 'Unassigned':
            nonconforming(f'{self.alias}: [Type 3] invalid opcode: {number}')
        if opcode != Enum_Opcode.update_error:
            if number in BGPV1_NOTIFICATION_DATA and len(data) - 2 != BGPV1_NOTIFICATION_DATA[number]:
                nonconforming(f'{self.alias}: [Type 3] {len(data) - 2} octet(s) of data for opcode {number}')
            return Data_Notification(opcode=opcode, subcode=None, data=data[2:])
        value = self._read_uint(data, 2, size=2, what='[Type 3] subcode')
        subcode = Enum_UpdateError.get(value)
        if subcode.name == 'Unassigned':
            nonconforming(f'{self.alias}: [Type 3] invalid subcode: {value}')
        return Data_Notification(opcode=opcode, subcode=subcode, data=data[4:])

    def _make_notification(self, data: 'Data_Notification | Mapping[str, Any]') -> 'bytes':
        """Make a NOTIFICATION message.

        Args:
            data: Message fields, i.e. ``opcode``, BGP Cease by default,
                ``subcode``, that of an update error alone, and ``data``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit, or ``subcode`` is given for
                another Opcode, or not for an update error.

        """
        opcode = self._make_index(data.get('opcode', Enum_Opcode.BGP_Cease), Enum_Opcode, bits=16,
                                  name='[Type 3] opcode')
        octets = int(opcode).to_bytes(2, 'big')
        subcode = data.get('subcode')
        if (subcode is None) == (opcode == Enum_Opcode.update_error):
            raise ProtocolError(f'{self.alias}: [Type 3] subcode {subcode!r} for opcode {int(opcode)}')
        if subcode is not None:
            octets += int(self._make_index(subcode, Enum_UpdateError, bits=16,
                                           name='[Type 3] subcode')).to_bytes(2, 'big')
        return octets + self._make_classful_octets(data.get('data', b''), '[Type 3] data')

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor, as the family base does by BGP-1's header.

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest of the segment) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class for a further whole message, or as
            :meth:`Application._import_next_layer
            <pcapkit.protocols.application.application.Application._import_next_layer>`
            returns otherwise.

        """
        rest = self._get_payload()[:length]
        if (proto == -1 and not self._sigterm and len(rest) >= BGPV1_HEADER_LENGTH
                and int.from_bytes(rest[2:4], 'big') <= len(rest)):
            return self._import_next_message(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return super(BGP, self)._import_next_layer(proto, length, packet=packet)  # pylint: disable=bad-super-call

    def _make_ipv4(self, value: 'Any', name: 'str') -> 'bytes':
        """Make a BGP-1 field of an IPv4 address.

        Args:
            value: The address.
            name: The field, as messages name it.

        Returns:
            Its four octets.

        Raises:
            ProtocolError: If ``value`` is no IPv4 address.

        """
        try:
            return ipaddress.IPv4Address(value).packed
        except ValueError:
            raise ProtocolError(f'{self.alias}: {name} invalid: {value!r}') from None

    def _make_count(self, given: 'Any', count: 'int', name: 'str', *, bits: 'int', strict: 'bool' = True) -> 'int':
        """Make a BGP-1 count of pairs.

        Args:
            given: The count given; :obj:`None` for ``count``.
            count: The pairs given.
            name: The field, as messages name it.
            bits: Width of the field.
            strict: Whether the count must be ``count``, as for pairs given as
                mappings rather than raw octets.

        Returns:
            The count.

        Raises:
            ProtocolError: If the count does not fit, or is not ``count`` where
                ``strict``.

        """
        value = self._make_uint(count if given is None else given, bits=bits, name=f'[Type 2] {name}')
        if strict and value != count:
            raise ProtocolError(f'{self.alias}: [Type 2] {name} {value} is not the {count} pair(s) given')
        return value
