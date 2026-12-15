# -*- coding: utf-8 -*-
"""MQTTv311 - MQTT Version 3.1.1
===================================

.. module:: pcapkit.protocols.application.mqttv311.protocol

:mod:`pcapkit.protocols.application.mqttv311.protocol` holds
:class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311`, the extractor for
the Control Packets of `MQTT Version 3.1.1`_, the OASIS Standard of Protocol Level
4. Each packet type has a data model of its own:

.. list-table::
   :header-rows: 1

   * - Packet types
     - Data model
     - Section
   * - CONNECT
     - :class:`~pcapkit.protocols.application.mqttv311.data.Connect`
     - 3.1
   * - CONNACK
     - :class:`~pcapkit.protocols.application.mqttv311.data.ConnAck`
     - 3.2
   * - PUBLISH
     - :class:`~pcapkit.protocols.application.mqttv311.data.Publish`
     - 3.3
   * - PUBACK, PUBREC, PUBREL, PUBCOMP, UNSUBACK
     - :class:`~pcapkit.protocols.application.mqttv311.data.Acknowledgement`
     - 3.4 to 3.7, 3.11
   * - SUBSCRIBE
     - :class:`~pcapkit.protocols.application.mqttv311.data.Subscribe`
     - 3.8
   * - SUBACK
     - :class:`~pcapkit.protocols.application.mqttv311.data.SubAck`
     - 3.9
   * - UNSUBSCRIBE
     - :class:`~pcapkit.protocols.application.mqttv311.data.Unsubscribe`
     - 3.10
   * - PINGREQ, PINGRESP, DISCONNECT
     - :class:`~pcapkit.protocols.application.mqttv311.data.Empty`
     - 3.12 to 3.14

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html

.. versionadded:: 1.12.0

"""
import inspect
from typing import TYPE_CHECKING

from pcapkit.const.mqtt.connect_return_code import ConnectReturnCode as Enum_ConnectReturnCode
from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType
from pcapkit.const.mqtt.qos import QoS as Enum_QoS
from pcapkit.const.mqtt.subscribe_return_code import SubscribeReturnCode as Enum_SubscribeReturnCode
from pcapkit.protocols.application.mqtt.const import MQTT_PROTOCOL_NAME
from pcapkit.protocols.application.mqtt.protocol import MQTT
from pcapkit.protocols.application.mqtt.schema import MQTT as Schema_MQTT
from pcapkit.protocols.application.mqttv311.const import (MQTTV311_ACKNOWLEDGEMENTS, MQTTV311_EMPTY,
                                                          MQTTV311_LEVEL, MQTTV311_MIMIC_ACCEPT,
                                                          MQTTV311_SUBACK_CODES)
from pcapkit.protocols.application.mqttv311.data import Acknowledgement as Data_Acknowledgement
from pcapkit.protocols.application.mqttv311.data import ConnAck as Data_ConnAck
from pcapkit.protocols.application.mqttv311.data import Connect as Data_Connect
from pcapkit.protocols.application.mqttv311.data import Empty as Data_Empty
from pcapkit.protocols.application.mqttv311.data import MQTTv311 as Data_MQTTv311
from pcapkit.protocols.application.mqttv311.data import Publish as Data_Publish
from pcapkit.protocols.application.mqttv311.data import SubAck as Data_SubAck
from pcapkit.protocols.application.mqttv311.data import Subscribe as Data_Subscribe
from pcapkit.protocols.application.mqttv311.data import Subscription as Data_Subscription
from pcapkit.protocols.application.mqttv311.data import Unsubscribe as Data_Unsubscribe
from pcapkit.utilities import config
from pcapkit.utilities.compat import Mapping
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['MQTTv311']


class MQTTv311(MQTT[Data_MQTTv311, Schema_MQTT],
               schema=Schema_MQTT, data=Data_MQTTv311):
    """This class implements MQTT Version 3.1.1.

    A packet is refused where its layout does not hold: a Remaining Length that
    does not decode or is not the octets after it; a field the packet ends inside,
    or octets after the last; a CONNECT packet whose Protocol Name is not ``MQTT``
    or Protocol Level not 4; a CONNACK, PUBACK, PUBREC, PUBREL, PUBCOMP or
    UNSUBACK packet whose Remaining Length is not 2, or a PINGREQ, PINGRESP or
    DISCONNECT packet's not 0; and a packet type of 0 or 15, reserved. A packet
    that breaks one of these format and value rules warns on a parse and is
    refused on a construction, as :ref:`rfc-conformance` has it:

    * a Remaining Length of more octets than Table 2.4 gives its value (section
      2.2.3), which ``length_width`` keeps for a rebuild;
    * fixed-header flags other than Table 2.2's, and a PUBLISH packet of QoS 3 or
      with the DUP flag at QoS 0 (sections 2.2.2 and 3.3.1);
    * a UTF-8 Encoded String that is not well-formed UTF-8, kept as :class:`bytes`,
      or holds U+0000 (section 1.5.3);
    * a zero Packet Identifier of a SUBSCRIBE, UNSUBSCRIBE or PUBLISH packet
      (section 2.3.1);
    * a CONNECT packet's reserved flag set, Will QoS or Will Retain set without
      the Will Flag, a Will QoS of 3, the Password Flag set without the User Name
      Flag, or an empty Client Identifier without Clean Session (sections 3.1.2
      and 3.1.3);
    * a CONNACK packet's reserved flags set, or Session Present with a non-zero
      return code (section 3.2.2);
    * an empty Topic Name or Topic Filter, a Topic Name holding a wildcard
      character, or a Topic Filter misplacing one (sections 4.7.1 and 4.7.3);
    * a SUBSCRIBE or UNSUBSCRIBE packet with no Topic Filter, a Requested QoS of
      3 or with its reserved bits set, and a SUBACK return code that is reserved
      (sections 3.8.3, 3.9.3 and 3.10.3).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or
    ``'scapy'``, each is read and built silently but for an empty topic, which
    Wireshark flags, and a PUBLISH packet of QoS 3, which Scapy reads with no
    Packet Identifier; see the :ref:`Mimic Mode table <mimic-mode-mqttv311>`.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["MQTT Version 3.1.1"]':
        """Name of current protocol."""
        return 'MQTT Version 3.1.1'

    @property
    def alias(self) -> 'Literal["MQTT v3.1.1"]':
        """Acronym of current protocol, as section 1.8.1 of MQTT Version 5.0 names it.

        .. versionchanged:: 1.12.0

           Was the class name, ``'MQTTv311'`` (:issue:`3719`).

        """
        return 'MQTT v3.1.1'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["MQTTv311"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member.

        """
        return ('MQTTv311',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_MQTTv311':  # pylint: disable=unused-argument
        """Read MQTT Version 3.1.1.

        Structure of an MQTT Control Packet's fixed header (section 2.2):

        .. code-block:: text

           Bit     7    6    5    4    3    2    1    0
                +-------------------+-------------------+
           byte 1   | Packet type       | Flags             |
                +-------------------+-------------------+
           byte 2...| Remaining Length, 1 to 4 octets       |
                +---------------------------------------+

        The variable header and the payload follow, as the packet type lays them
        out.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the packet's layout does not hold, as the class
                lists; or, on a construction, if it breaks a format or value rule.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule, unless :data:`~pcapkit.utilities.config.MIMIC`
                accepts it.

        """
        if length is None:
            length = len(self)
        data = self.__header__.data

        mqtt = self._read_control_packet(data)
        return self._decode_next_layer(mqtt, -1, length - len(data))

    def make(self, *,
             type: 'Optional[Enum_PacketType | int]' = None,  # pylint: disable=redefined-builtin
             flags: 'Optional[int]' = None,
             clean_session: 'Optional[bool]' = None,
             will_qos: 'Optional[Enum_QoS | int]' = None,
             will_retain: 'Optional[bool]' = None,
             reserved: 'Optional[bool | int]' = None,
             keep_alive: 'Optional[int]' = None,
             client_id: 'Optional[str | bytes]' = None,
             will_topic: 'Optional[str | bytes]' = None,
             will_message: 'Optional[bytes]' = None,
             username: 'Optional[str | bytes]' = None,
             password: 'Optional[bytes]' = None,
             session_present: 'Optional[bool]' = None,
             return_code: 'Optional[Enum_ConnectReturnCode | int]' = None,
             dup: 'Optional[bool]' = None,
             qos: 'Optional[Enum_QoS | int]' = None,
             retain: 'Optional[bool]' = None,
             topic: 'Optional[str | bytes]' = None,
             packet_id: 'Optional[int]' = None,
             message: 'Optional[bytes]' = None,
             subscriptions: 'Optional[Iterable[Data_Subscription | Mapping[str, Any] | tuple[Any, ...]]]' = None,
             return_codes: 'Optional[Iterable[Enum_SubscribeReturnCode | int]]' = None,
             topic_filters: 'Optional[Iterable[str | bytes]]' = None,
             length_width: 'Optional[int]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_MQTT':
        """Make (construct) packet data.

        ``type`` names the packet, and takes the keywords of its data model, every
        other refused: those of
        :class:`~pcapkit.protocols.application.mqttv311.data.Connect`,
        :class:`~pcapkit.protocols.application.mqttv311.data.ConnAck`,
        :class:`~pcapkit.protocols.application.mqttv311.data.Publish`,
        :class:`~pcapkit.protocols.application.mqttv311.data.Acknowledgement`,
        :class:`~pcapkit.protocols.application.mqttv311.data.Subscribe`,
        :class:`~pcapkit.protocols.application.mqttv311.data.SubAck`,
        :class:`~pcapkit.protocols.application.mqttv311.data.Unsubscribe` or
        :class:`~pcapkit.protocols.application.mqttv311.data.Empty`. The octets
        are then read back, so that a construction holds to the rules the class
        lists. A :obj:`str` is encoded as UTF-8, and :class:`bytes` are written
        verbatim.

        Args:
            type: Packet type.
            flags: Fixed-header flags of a packet other than PUBLISH; :obj:`None`
                for Table 2.2's.
            clean_session: Clean Session flag; :obj:`None` for set.
            will_qos: Will QoS; :obj:`None` for 0.
            will_retain: Will Retain flag; :obj:`None` for clear.
            reserved: CONNECT's reserved flag, or CONNACK's reserved bits;
                :obj:`None` for zero.
            keep_alive: Keep Alive; :obj:`None` for 0.
            client_id: Client Identifier; :obj:`None` for an empty one.
            will_topic: Will Topic, which sets the Will Flag; :obj:`None` for no
                Will Message.
            will_message: Will Message, which sets the Will Flag; :obj:`None` for
                no Will Message.
            username: User Name, which sets its flag; :obj:`None` for none.
            password: Password, which sets its flag; :obj:`None` for none.
            session_present: Session Present flag; :obj:`None` for clear.
            return_code: Connect Return code; :obj:`None` for 0.
            dup: DUP flag; :obj:`None` for clear.
            qos: QoS level; :obj:`None` for 0.
            retain: RETAIN flag; :obj:`None` for clear.
            topic: Topic Name; :obj:`None` for an empty one.
            packet_id: Packet Identifier, which every packet type but CONNECT,
                CONNACK, the empty ones and a PUBLISH packet of QoS 0 needs.
            message: Application Message; :obj:`None` for an empty one.
            subscriptions: Topic Filters and their Requested QoS, each a
                :class:`~pcapkit.protocols.application.mqttv311.data.Subscription`,
                a mapping of its keys, or a ``(topic_filter, qos)`` pair.
            return_codes: SUBACK Return Codes.
            topic_filters: UNSUBSCRIBE Topic Filters.
            length_width: Octets of the Remaining Length; :obj:`None` for the
                fewest its value takes.
            payload: Octets after the packet, e.g. a further packet in the same
                segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is missing or names no packet type of MQTT
                3.1.1; if a keyword is not its packet type's; if a value does not
                fit its field, or an enumeration field is given a name or a
                :obj:`bool`; or if the octets made would not read back. On a
                construction, :meth:`read` then refuses those breaking a format or
                value rule.

        """
        if type is None:
            raise ProtocolError('MQTT v3.1.1: no packet type; pass type')
        type_ = self._make_index(type, Enum_PacketType, bits=4, name='packet type')
        given = {name: value for name, value in (
            ('clean_session', clean_session), ('will_qos', will_qos), ('will_retain', will_retain),
            ('reserved', reserved), ('keep_alive', keep_alive), ('client_id', client_id),
            ('will_topic', will_topic), ('will_message', will_message), ('username', username),
            ('password', password), ('session_present', session_present), ('return_code', return_code),
            ('dup', dup), ('qos', qos), ('retain', retain), ('topic', topic), ('packet_id', packet_id),
            ('message', message), ('subscriptions', subscriptions), ('return_codes', return_codes),
            ('topic_filters', topic_filters),
        ) if value is not None}
        return Schema_MQTT(data=self._make_control_packet(type_, flags, given, length_width), payload=payload)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_MQTTv311') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: ``version``, which names the
            member, ``length_width``, and the keywords of the packet type's maker.

        """
        fields = {
            'version': data.get('version'),
            'type': data.get('type'),
            'length_width': data.get('length_width'),
        }  # type: dict[str, Any]
        type_ = data.get('type')
        maker = None if type_ is None else cls._maker_of(type_)
        if maker is not None:
            for name in inspect.signature(maker).parameters:
                if name not in ('self', 'type_'):
                    fields[name] = data.get(name)
        fields['payload'] = cls._make_payload(data)
        return fields

    def _read_control_packet(self, data: 'bytes') -> 'Data_MQTTv311':
        """Read the Control Packet ``data`` holds.

        Args:
            data: Octets of the packet.

        Returns:
            Its data model, of its packet type.

        Raises:
            ProtocolError: If its layout does not hold, or its packet type is 0 or
                15, reserved.

        """
        type_, flags, width, offset = self._read_fixed_header(data)
        body = data[offset:]
        if type_ == Enum_PacketType.CONNECT:
            return self._read_connect(type_, flags, body, width)
        if type_ == Enum_PacketType.CONNACK:
            return self._read_connack(type_, flags, body, width)
        if type_ == Enum_PacketType.PUBLISH:
            return self._read_publish(type_, flags, body, width)
        if type_ in MQTTV311_ACKNOWLEDGEMENTS:
            return self._read_acknowledgement(type_, flags, body, width)
        if type_ == Enum_PacketType.SUBSCRIBE:
            return self._read_subscribe(type_, flags, body, width)
        if type_ == Enum_PacketType.SUBACK:
            return self._read_suback(type_, flags, body, width)
        if type_ == Enum_PacketType.UNSUBSCRIBE:
            return self._read_unsubscribe(type_, flags, body, width)
        if type_ in MQTTV311_EMPTY:
            return self._read_empty(type_, flags, body, width)
        raise ProtocolError(f'MQTT v3.1.1: invalid packet type: {int(type_)}, reserved')

    def _make_control_packet(self, type_: 'Enum_PacketType', flags: 'Optional[int]',
                             given: 'dict[str, Any]', width: 'Optional[int]' = None) -> 'bytes':
        """Make a Control Packet with the maker of its packet type.

        Args:
            type_: Packet type.
            flags: Fixed-header flags, :obj:`None` for the packet type's.
            given: The keywords of :meth:`make` given for its fields.
            width: Octets of its Remaining Length, :obj:`None` for the fewest.

        Returns:
            The packet.

        Raises:
            ProtocolError: If ``type_`` names no packet type of MQTT 3.1.1, or a
                keyword of ``given`` is not its maker's.

        """
        maker = self._maker_of(type_)
        if maker is None:
            raise ProtocolError(f'MQTT v3.1.1: invalid packet type: {int(type_)}, reserved')
        unexpected = sorted(set(given) - set(inspect.signature(maker).parameters))
        if unexpected:
            raise ProtocolError(f'MQTT v3.1.1: invalid keyword(s) for {type_.name}: {", ".join(unexpected)}')
        made_flags, body = maker(self, type_, flags=flags, **given)
        return self._make_fixed_header(type_, made_flags, body, width)

    @classmethod
    def _maker_of(cls, type_: 'Enum_PacketType | int') -> 'Optional[Callable[..., tuple[int, bytes]]]':
        """The maker of a packet type, whose keywords are the fields of its data model.

        Args:
            type_: Packet type.

        Returns:
            The function, called with the instance, or :obj:`None` for a packet type
            of 0 or 15, reserved.

        """
        if type_ == Enum_PacketType.CONNECT:
            return cls._make_connect
        if type_ == Enum_PacketType.CONNACK:
            return cls._make_connack
        if type_ == Enum_PacketType.PUBLISH:
            return cls._make_publish
        if type_ in MQTTV311_ACKNOWLEDGEMENTS:
            return cls._make_acknowledgement
        if type_ == Enum_PacketType.SUBSCRIBE:
            return cls._make_subscribe
        if type_ == Enum_PacketType.SUBACK:
            return cls._make_suback
        if type_ == Enum_PacketType.UNSUBSCRIBE:
            return cls._make_unsubscribe
        if type_ in MQTTV311_EMPTY:
            return cls._make_empty
        return None

    def _read_connect(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_Connect':
        """Read a CONNECT packet (section 3.1).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header and payload.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If its layout does not hold, or its Protocol Name is not
                ``MQTT`` or Protocol Level not 4.

        """
        name, offset = self._read_binary_data(body, 0, 'Protocol Name')
        if name != MQTT_PROTOCOL_NAME:
            raise ProtocolError(f'MQTT v3.1.1: invalid Protocol Name: {name!r}')
        level, offset = self._read_integer(body, offset, 1, 'Protocol Level')
        if level != MQTTV311_LEVEL:
            raise ProtocolError(f'MQTT v3.1.1: invalid Protocol Level: {level}')
        connect, offset = self._read_integer(body, offset, 1, 'Connect Flags')
        keep_alive, offset = self._read_integer(body, offset, 2, 'Keep Alive')
        client_id, offset = self._read_binary_data(body, offset, 'Client Identifier')
        will_topic = will_message = username = password = None  # type: Optional[bytes]
        if connect & 0x04:
            will_topic, offset = self._read_binary_data(body, offset, 'Will Topic')
            will_message, offset = self._read_binary_data(body, offset, 'Will Message')
        if connect & 0x80:
            username, offset = self._read_binary_data(body, offset, 'User Name')
        if connect & 0x40:
            password, offset = self._read_binary_data(body, offset, 'Password')
        self._read_end(type_, body, offset)

        self._check_flags(type_, flags)
        self._check_connect_flags(connect)
        mimic = self._mimic('value')
        if connect & 0x40 and not connect & 0x80:
            nonconforming('MQTT v3.1.1: invalid CONNECT: Password Flag set without the User Name Flag', mimic=mimic)
        if not client_id and not connect & 0x02:
            nonconforming('MQTT v3.1.1: invalid CONNECT: empty Client Identifier without Clean Session',
                          mimic=mimic)
        if will_topic is not None:
            self._check_topic_name(will_topic, 'Will Topic')
        return Data_Connect(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            clean_session=bool(connect & 0x02),
            will_qos=Enum_QoS.get(connect >> 3 & 0x03),
            will_retain=bool(connect & 0x20),
            reserved=bool(connect & 0x01),
            keep_alive=keep_alive,
            client_id=self._decode_utf8(client_id, 'Client Identifier'),
            will_topic=None if will_topic is None else self._decode_utf8(will_topic, 'Will Topic'),
            will_message=will_message,
            username=None if username is None else self._decode_utf8(username, 'User Name'),
            password=password,
        )

    def _make_connect(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                      clean_session: 'bool' = True, will_qos: 'Enum_QoS | int' = 0, will_retain: 'bool' = False,
                      reserved: 'bool | int' = False, keep_alive: 'int' = 0, client_id: 'str | bytes' = '',
                      will_topic: 'Optional[str | bytes]' = None, will_message: 'Optional[bytes]' = None,
                      username: 'Optional[str | bytes]' = None,
                      password: 'Optional[bytes]' = None) -> 'tuple[int, bytes]':
        """Make a CONNECT packet; its Will Flag is set where ``will_topic`` or
        ``will_message`` is given, the other then empty.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            clean_session: Clean Session flag.
            will_qos: Will QoS.
            will_retain: Will Retain flag.
            reserved: Reserved flag.
            keep_alive: Keep Alive.
            client_id: Client Identifier.
            will_topic: Will Topic.
            will_message: Will Message.
            username: User Name.
            password: Password.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        """
        will = will_topic is not None or will_message is not None
        connect = (
            (username is not None) << 7 | (password is not None) << 6
            | self._make_uint(will_retain, bits=1, name='Will Retain') << 5
            | int(self._make_index(will_qos, Enum_QoS, bits=2, name='Will QoS')) << 3
            | will << 2 | self._make_uint(clean_session, bits=1, name='Clean Session') << 1
            | self._make_uint(reserved, bits=1, name='reserved flag')
        )
        body = (self._make_utf8(MQTT_PROTOCOL_NAME, 'Protocol Name') + bytes([MQTTV311_LEVEL, connect])
                + self._make_uint(keep_alive, bits=16, name='Keep Alive').to_bytes(2, 'big')
                + self._make_utf8(client_id, 'Client Identifier'))
        if will:
            body += self._make_utf8(b'' if will_topic is None else will_topic, 'Will Topic')
            body += self._make_binary_data(b'' if will_message is None else will_message, 'Will Message')
        if username is not None:
            body += self._make_utf8(username, 'User Name')
        if password is not None:
            body += self._make_binary_data(password, 'Password')
        return self._make_flags(type_, flags), body

    def _read_connack(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_ConnAck':
        """Read a CONNACK packet (section 3.2).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If its Remaining Length is not 2.

        """
        self._read_length(type_, body, 2)
        self._check_flags(type_, flags)
        self._check_acknowledge_flags(body[0], body[1])
        return Data_ConnAck(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            session_present=bool(body[0] & 0x01),
            reserved=body[0] >> 1,
            return_code=Enum_ConnectReturnCode.get(body[1]),
        )

    def _make_connack(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                      session_present: 'bool' = False, reserved: 'int' = 0,
                      return_code: 'Enum_ConnectReturnCode | int' = 0) -> 'tuple[int, bytes]':
        """Make a CONNACK packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            session_present: Session Present flag.
            reserved: Reserved bits 7 to 1 of the Connect Acknowledge Flags.
            return_code: Connect Return code.

        Returns:
            Its fixed-header flags, and its variable header.

        """
        acknowledge = (self._make_uint(reserved, bits=7, name='reserved bits') << 1
                       | self._make_uint(session_present, bits=1, name='Session Present'))
        code = self._make_index(return_code, Enum_ConnectReturnCode, bits=8, name='return code')
        return self._make_flags(type_, flags), bytes([acknowledge, int(code)])

    def _read_publish(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_Publish':
        """Read a PUBLISH packet (section 3.3).

        A packet of QoS 3, reserved, is read with a Packet Identifier, as Wireshark
        reads it.

        Args:
            type_: Packet type.
            flags: Fixed-header flags, its DUP flag, QoS and RETAIN flag.
            body: Its variable header and payload.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If it ends inside its Topic Name or Packet Identifier.

        """
        dup, qos, retain = bool(flags & 0x08), flags >> 1 & 0x03, bool(flags & 0x01)
        topic, offset = self._read_binary_data(body, 0, 'Topic Name')
        packet_id = None  # type: Optional[int]
        if qos:
            packet_id, offset = self._read_integer(body, offset, 2, 'Packet Identifier')

        self._check_publish_flags(dup, qos)
        self._check_topic_name(topic, 'Topic Name')
        if packet_id is not None:
            self._check_packet_id(type_, packet_id)
        return Data_Publish(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            dup=dup,
            qos=Enum_QoS.get(qos),
            retain=retain,
            topic=self._decode_utf8(topic, 'Topic Name'),
            packet_id=packet_id,
            message=body[offset:],
        )

    def _make_publish(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,  # pylint: disable=unused-argument
                      dup: 'bool' = False, qos: 'Enum_QoS | int' = 0, retain: 'bool' = False,
                      topic: 'str | bytes' = '', packet_id: 'Optional[int]' = None,
                      message: 'bytes' = b'') -> 'tuple[int, bytes]':
        """Make a PUBLISH packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags, which must not be given: ``dup``, ``qos``
                and ``retain`` are.
            dup: DUP flag.
            qos: QoS level.
            retain: RETAIN flag.
            topic: Topic Name.
            packet_id: Packet Identifier, given at a QoS above 0 alone.
            message: Application Message.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        Raises:
            ProtocolError: If ``flags`` is given, or ``packet_id`` is given at QoS 0
                or missing at another.

        """
        if flags is not None:
            raise ProtocolError('MQTT v3.1.1: invalid keyword(s) for PUBLISH: flags; give dup, qos and retain')
        level = int(self._make_index(qos, Enum_QoS, bits=2, name='QoS'))
        if (packet_id is None) == bool(level):
            raise ProtocolError(f'MQTT v3.1.1: invalid PUBLISH: packet_id={packet_id!r} at QoS {level}')
        body = self._make_utf8(topic, 'Topic Name')
        if packet_id is not None:
            body += self._make_uint(packet_id, bits=16, name='Packet Identifier').to_bytes(2, 'big')
        made = (self._make_uint(dup, bits=1, name='DUP') << 3 | level << 1
                | self._make_uint(retain, bits=1, name='RETAIN'))
        return made, body + self._make_bytes(message, 'Application Message')

    def _read_acknowledgement(self, type_: 'Enum_PacketType', flags: 'int',
                              body: 'bytes', width: 'int') -> 'Data_Acknowledgement':
        """Read a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK packet (sections 3.4 to
        3.7 and 3.11).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header, its Packet Identifier.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If its Remaining Length is not 2.

        """
        self._read_length(type_, body, 2)
        self._check_flags(type_, flags)
        return Data_Acknowledgement(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=int.from_bytes(body, 'big'),
        )

    def _make_acknowledgement(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                              packet_id: 'Optional[int]' = None) -> 'tuple[int, bytes]':
        """Make a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.

        Returns:
            Its fixed-header flags, and its variable header.

        """
        return self._make_flags(type_, flags), self._make_packet_id(type_, packet_id)

    def _read_subscribe(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_Subscribe':
        """Read a SUBSCRIBE packet (section 3.8).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header and payload.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If it ends inside its Packet Identifier or a Topic
                Filter, or before a Topic Filter's Requested QoS.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        entries = []  # type: list[tuple[bytes, int]]
        while offset < len(body):
            topic_filter, offset = self._read_binary_data(body, offset, 'Topic Filter')
            requested, offset = self._read_integer(body, offset, 1, 'Requested QoS')
            entries.append((topic_filter, requested))

        self._check_flags(type_, flags)
        self._check_packet_id(type_, packet_id)
        self._check_entries(type_, len(entries))
        mimic = self._mimic('value')
        subscriptions = []  # type: list[Data_Subscription]
        for topic_filter, requested in entries:
            self._check_topic_filter(topic_filter)
            if requested & 0xFC:
                nonconforming(f'MQTT v3.1.1: invalid Requested QoS: reserved bits {requested >> 2:#x} set', mimic=mimic)
            if requested & 0x03 == 3:
                nonconforming('MQTT v3.1.1: invalid Requested QoS: 3, reserved', mimic=mimic)
            subscriptions.append(Data_Subscription(
                topic_filter=self._decode_utf8(topic_filter, 'Topic Filter'),
                qos=Enum_QoS.get(requested & 0x03),
                reserved=requested >> 2,
            ))
        return Data_Subscribe(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            subscriptions=tuple(subscriptions),
        )

    def _make_subscribe(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                        packet_id: 'Optional[int]' = None,
                        subscriptions: 'Iterable[Data_Subscription | Mapping[str, Any] | tuple[Any, ...]]' = (),
                        ) -> 'tuple[int, bytes]':
        """Make a SUBSCRIBE packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            subscriptions: Topic Filters and their Requested QoS, each a data model,
                a mapping of its keys, or a ``(topic_filter, qos)`` pair.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        Raises:
            ProtocolError: If ``subscriptions`` is not an iterable of such entries.

        """
        body = self._make_packet_id(type_, packet_id)
        for entry in self._make_entries(subscriptions, 'subscriptions'):
            if isinstance(entry, Mapping):
                topic_filter, qos, reserved = entry.get('topic_filter'), entry.get('qos', 0), entry.get('reserved', 0)
            elif isinstance(entry, tuple) and len(entry) == 2:
                (topic_filter, qos), reserved = entry, 0
            else:
                raise ProtocolError(f'MQTT v3.1.1: invalid subscription: {entry!r}')
            requested = (self._make_uint(reserved, bits=6, name='reserved bits') << 2
                         | int(self._make_index(qos, Enum_QoS, bits=2, name='Requested QoS')))
            body += self._make_utf8(topic_filter, 'Topic Filter') + bytes([requested])
        return self._make_flags(type_, flags), body

    def _read_suback(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_SubAck':
        """Read a SUBACK packet (section 3.9).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header and payload.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If it ends inside its Packet Identifier.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        self._check_flags(type_, flags)
        for code in body[offset:]:
            if code not in MQTTV311_SUBACK_CODES:
                nonconforming(f'MQTT v3.1.1: invalid SUBACK return code: {code:#04x}, reserved',
                              mimic=self._mimic('value'))
        return Data_SubAck(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            return_codes=tuple(Enum_SubscribeReturnCode.get(code) for code in body[offset:]),
        )

    def _make_suback(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                     packet_id: 'Optional[int]' = None,
                     return_codes: 'Iterable[Enum_SubscribeReturnCode | int]' = ()) -> 'tuple[int, bytes]':
        """Make a SUBACK packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            return_codes: Return Codes.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        """
        codes = bytes(int(self._make_index(code, Enum_SubscribeReturnCode, bits=8, name='return code'))
                      for code in self._make_entries(return_codes, 'return_codes'))
        return self._make_flags(type_, flags), self._make_packet_id(type_, packet_id) + codes

    def _read_unsubscribe(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes',
                          width: 'int') -> 'Data_Unsubscribe':
        """Read an UNSUBSCRIBE packet (section 3.10).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header and payload.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If it ends inside its Packet Identifier or a Topic Filter.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        topic_filters = []  # type: list[bytes]
        while offset < len(body):
            topic_filter, offset = self._read_binary_data(body, offset, 'Topic Filter')
            topic_filters.append(topic_filter)

        self._check_flags(type_, flags)
        self._check_packet_id(type_, packet_id)
        self._check_entries(type_, len(topic_filters))
        for topic_filter in topic_filters:
            self._check_topic_filter(topic_filter)
        return Data_Unsubscribe(
            version=MQTTV311_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            topic_filters=tuple(self._decode_utf8(topic_filter, 'Topic Filter') for topic_filter in topic_filters),
        )

    def _make_unsubscribe(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                          packet_id: 'Optional[int]' = None,
                          topic_filters: 'Iterable[str | bytes]' = ()) -> 'tuple[int, bytes]':
        """Make an UNSUBSCRIBE packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            topic_filters: Topic Filters.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        """
        body = self._make_packet_id(type_, packet_id)
        for topic_filter in self._make_entries(topic_filters, 'topic_filters'):
            body += self._make_utf8(topic_filter, 'Topic Filter')
        return self._make_flags(type_, flags), body

    def _read_empty(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_Empty':
        """Read a PINGREQ, PINGRESP or DISCONNECT packet (sections 3.12 to 3.14).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: The octets after its fixed header.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If its Remaining Length is not 0.

        """
        self._read_length(type_, body, 0)
        self._check_flags(type_, flags)
        return Data_Empty(
            version=MQTTV311_LEVEL,
            type=type_,
            length=0,
            length_width=width,
            flags=flags,
        )

    def _make_empty(self, type_: 'Enum_PacketType', flags: 'Optional[int]') -> 'tuple[int, bytes]':
        """Make a PINGREQ, PINGRESP or DISCONNECT packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.

        Returns:
            Its fixed-header flags, and no octets after them.

        """
        return self._make_flags(type_, flags), b''

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names.

        Args:
            site: The rule broken: ``'value'``, ``'empty'`` for an empty Topic Name
                or Topic Filter, ``'publish_qos'`` for a PUBLISH packet of QoS 3, or
                ``'variable_integer'`` for a Remaining Length of more octets than
                its value takes.

        Returns:
            ``'accept'`` where the engine reads and builds the value silently, as
            :data:`~pcapkit.protocols.application.mqttv311.const.MQTTV311_MIMIC_ACCEPT`
            lists them: ``dissect_mqtt`` in
            :file:`epan/dissectors/packet-mqtt.c` checks none of the rules but an
            empty topic, which ``ei_illegal_length`` flags, and the ``MQTT`` layers
            of :file:`scapy/contrib/mqtt.py` check none and read a PUBLISH packet of
            QoS 3 with no Packet Identifier; :obj:`None` where it flags the value,
            as DPKT has no MQTT layer.

        """
        return 'accept' if config.MIMIC in MQTTV311_MIMIC_ACCEPT[site] else None
