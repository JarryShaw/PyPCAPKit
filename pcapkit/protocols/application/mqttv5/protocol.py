# -*- coding: utf-8 -*-
"""MQTTv5 - MQTT Version 5.0
===============================

.. module:: pcapkit.protocols.application.mqttv5.protocol

:mod:`pcapkit.protocols.application.mqttv5.protocol` holds
:class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`, the extractor for the
Control Packets of `MQTT Version 5.0`_, the OASIS Standard of Protocol Version 5.
It lays out MQTT 3.1.1's packets with properties (section 2.2.2) and reason codes
(section 2.4), and adds the AUTH packet. Each packet type has a data model of its
own:

.. list-table::
   :header-rows: 1

   * - Packet types
     - Data model
     - Section
   * - CONNECT
     - :class:`~pcapkit.protocols.application.mqttv5.data.Connect`
     - 3.1
   * - CONNACK
     - :class:`~pcapkit.protocols.application.mqttv5.data.ConnAck`
     - 3.2
   * - PUBLISH
     - :class:`~pcapkit.protocols.application.mqttv5.data.Publish`
     - 3.3
   * - PUBACK, PUBREC, PUBREL, PUBCOMP
     - :class:`~pcapkit.protocols.application.mqttv5.data.PublishResponse`
     - 3.4 to 3.7
   * - SUBSCRIBE
     - :class:`~pcapkit.protocols.application.mqttv5.data.Subscribe`
     - 3.8
   * - SUBACK
     - :class:`~pcapkit.protocols.application.mqttv5.data.SubAck`
     - 3.9
   * - UNSUBSCRIBE
     - :class:`~pcapkit.protocols.application.mqttv5.data.Unsubscribe`
     - 3.10
   * - UNSUBACK
     - :class:`~pcapkit.protocols.application.mqttv5.data.UnsubAck`
     - 3.11
   * - PINGREQ, PINGRESP
     - :class:`~pcapkit.protocols.application.mqttv5.data.Empty`
     - 3.12, 3.13
   * - DISCONNECT
     - :class:`~pcapkit.protocols.application.mqttv5.data.Disconnect`
     - 3.14
   * - AUTH
     - :class:`~pcapkit.protocols.application.mqttv5.data.Auth`
     - 3.15

.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

.. versionadded:: 1.12.0

"""
import inspect
from typing import TYPE_CHECKING

from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType
from pcapkit.const.mqtt.property_identifier import PropertyIdentifier as Enum_PropertyIdentifier
from pcapkit.const.mqtt.qos import QoS as Enum_QoS
from pcapkit.const.mqtt.reason_code import ReasonCode as Enum_ReasonCode
from pcapkit.const.mqtt.retain_handling import RetainHandling as Enum_RetainHandling
from pcapkit.protocols.application.mqtt.const import MQTT_PROTOCOL_NAME
from pcapkit.protocols.application.mqtt.protocol import MQTT
from pcapkit.protocols.application.mqtt.schema import MQTT as Schema_MQTT
from pcapkit.protocols.application.mqttv5.const import (MQTTV5_BINARY, MQTTV5_BYTE, MQTTV5_EMPTY,
                                                        MQTTV5_FOUR_BYTE, MQTTV5_LEVEL,
                                                        MQTTV5_MIMIC_ACCEPT, MQTTV5_NON_ZERO,
                                                        MQTTV5_PAIR, MQTTV5_PROPERTIES_AUTH,
                                                        MQTTV5_PROPERTIES_CONNACK,
                                                        MQTTV5_PROPERTIES_CONNECT,
                                                        MQTTV5_PROPERTIES_DISCONNECT,
                                                        MQTTV5_PROPERTIES_PUBLISH,
                                                        MQTTV5_PROPERTIES_RESPONSE,
                                                        MQTTV5_PROPERTIES_SUBSCRIBE,
                                                        MQTTV5_PROPERTIES_UNSUBSCRIBE,
                                                        MQTTV5_PROPERTIES_WILL,
                                                        MQTTV5_PUBLISH_RESPONSES,
                                                        MQTTV5_REASON_PACKETS, MQTTV5_REASONS_AUTH,
                                                        MQTTV5_REASONS_CONNACK,
                                                        MQTTV5_REASONS_DISCONNECT,
                                                        MQTTV5_REASONS_PUBACK,
                                                        MQTTV5_REASONS_PUBREL,
                                                        MQTTV5_REASONS_SUBACK,
                                                        MQTTV5_REASONS_UNSUBACK, MQTTV5_TWO_BYTE,
                                                        MQTTV5_UTF8, MQTTV5_VARIABLE_BYTE)
from pcapkit.protocols.application.mqttv5.data import Auth as Data_Auth
from pcapkit.protocols.application.mqttv5.data import ConnAck as Data_ConnAck
from pcapkit.protocols.application.mqttv5.data import Connect as Data_Connect
from pcapkit.protocols.application.mqttv5.data import Disconnect as Data_Disconnect
from pcapkit.protocols.application.mqttv5.data import Empty as Data_Empty
from pcapkit.protocols.application.mqttv5.data import MQTTv5 as Data_MQTTv5
from pcapkit.protocols.application.mqttv5.data import Property as Data_Property
from pcapkit.protocols.application.mqttv5.data import Publish as Data_Publish
from pcapkit.protocols.application.mqttv5.data import PublishResponse as Data_PublishResponse
from pcapkit.protocols.application.mqttv5.data import SubAck as Data_SubAck
from pcapkit.protocols.application.mqttv5.data import Subscribe as Data_Subscribe
from pcapkit.protocols.application.mqttv5.data import Subscription as Data_Subscription
from pcapkit.protocols.application.mqttv5.data import UnsubAck as Data_UnsubAck
from pcapkit.protocols.application.mqttv5.data import Unsubscribe as Data_Unsubscribe
from pcapkit.utilities import config
from pcapkit.utilities.compat import Mapping
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['MQTTv5']


class MQTTv5(MQTT[Data_MQTTv5, Schema_MQTT],
             schema=Schema_MQTT, data=Data_MQTTv5):
    """This class implements MQTT Version 5.0.

    A packet is refused where its layout does not hold: a Remaining Length,
    Property Length or Property Identifier that does not decode, or a Remaining
    Length that is not the octets after it; a field the packet or its properties
    end inside, or octets after the last; a Property Identifier Table 2-4 does not
    assign, whose value has no known length; a CONNECT packet whose Protocol Name
    is not ``MQTT`` or Protocol Version not 5; a PINGREQ or PINGRESP packet whose
    Remaining Length is not 0; and a packet type of 0, reserved. A packet that
    breaks one of these format and value rules warns on a parse and is refused on
    a construction, as :ref:`rfc-conformance` has it:

    * a Remaining Length, Property Length, Property Identifier or Subscription
      Identifier of more octets than its value takes (section 1.5.5), which the
      data model's ``*_width`` fields keep for a rebuild;
    * fixed-header flags other than Table 2-2's, and a PUBLISH packet of QoS 3 or
      with the DUP flag at QoS 0 (sections 2.1.3 and 3.3.1);
    * a UTF-8 Encoded String that is not well-formed UTF-8, kept as :class:`bytes`,
      or holds U+0000 (section 1.5.4);
    * a zero Packet Identifier of a SUBSCRIBE, UNSUBSCRIBE or PUBLISH packet
      (section 2.2.1);
    * a property its packet does not take (Table 2-4), one other than User
      Property given twice, but for Subscription Identifier in a PUBLISH packet,
      a Byte property other than 0 or 1, and a zero Receive Maximum, Maximum
      Packet Size, Topic Alias or Subscription Identifier (section 3);
    * a Reason Code its packet does not take (Table 2-6), and an AUTH packet with
      a Reason Code but no Property Length (section 3.15.2);
    * a CONNECT packet's reserved flag set, Will QoS or Will Retain set without
      the Will Flag, or a Will QoS of 3 (section 3.1.2);
    * a CONNACK packet's reserved flags set, or Session Present with a non-zero
      Reason Code (section 3.2.2);
    * an empty Topic Filter, or Topic Name but for a PUBLISH packet's with a Topic
      Alias, a Topic Name holding a wildcard character, or a Topic Filter
      misplacing one (sections 3.3.2.1, 4.7.1 and 4.7.3);
    * a SUBSCRIBE or UNSUBSCRIBE packet with no Topic Filter, and Subscription
      Options of a Maximum QoS of 3, a Retain Handling of 3, or their reserved
      bits set (sections 3.8.3 and 3.10.3).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, each is read
    and built silently but for an empty topic, which Wireshark flags, and a
    Property Identifier of more octets than its value takes, which Wireshark reads
    as one octet; see the :ref:`Mimic Mode table <mimic-mode-mqttv5>`.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["MQTT Version 5.0"]':
        """Name of current protocol."""
        return 'MQTT Version 5.0'

    @property
    def alias(self) -> 'Literal["MQTT v5.0"]':
        """Acronym of current protocol, as section 1.8.2 of MQTT Version 5.0 names it.

        .. versionchanged:: 1.12.0

           Was the class name, ``'MQTTv5'`` (:issue:`3719`).

        """
        return 'MQTT v5.0'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["MQTTv5"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member.

        """
        return ('MQTTv5',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_MQTTv5':  # pylint: disable=unused-argument
        """Read MQTT Version 5.0.

        Structure of an MQTT Control Packet's fixed header (section 2.1.1):

        .. code-block:: text

           Bit     7    6    5    4    3    2    1    0
                +-------------------+-------------------+
           byte 1   | Packet type       | Flags             |
                +-------------------+-------------------+
           byte 2...| Remaining Length, 1 to 4 octets       |
                +---------------------------------------+

        The variable header and the payload follow, as the packet type lays them
        out, and the variable header of every packet type but PINGREQ and
        PINGRESP holds properties: a Property Length, then each Property
        Identifier and its value (section 2.2.2).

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
             clean_start: 'Optional[bool]' = None,
             will_qos: 'Optional[Enum_QoS | int]' = None,
             will_retain: 'Optional[bool]' = None,
             reserved: 'Optional[bool | int]' = None,
             keep_alive: 'Optional[int]' = None,
             properties: 'Optional[Iterable[Data_Property | Mapping[str, Any] | tuple[Any, Any]]]' = None,
             properties_width: 'Optional[int]' = None,
             client_id: 'Optional[str | bytes]' = None,
             will_properties: 'Optional[Iterable[Data_Property | Mapping[str, Any] | tuple[Any, Any]]]' = None,
             will_properties_width: 'Optional[int]' = None,
             will_topic: 'Optional[str | bytes]' = None,
             will_message: 'Optional[bytes]' = None,
             username: 'Optional[str | bytes]' = None,
             password: 'Optional[bytes]' = None,
             session_present: 'Optional[bool]' = None,
             reason: 'Optional[Enum_ReasonCode | int]' = None,
             dup: 'Optional[bool]' = None,
             qos: 'Optional[Enum_QoS | int]' = None,
             retain: 'Optional[bool]' = None,
             topic: 'Optional[str | bytes]' = None,
             packet_id: 'Optional[int]' = None,
             message: 'Optional[bytes]' = None,
             subscriptions: 'Optional[Iterable[Data_Subscription | Mapping[str, Any] | tuple[Any, ...]]]' = None,
             reasons: 'Optional[Iterable[Enum_ReasonCode | int]]' = None,
             topic_filters: 'Optional[Iterable[str | bytes]]' = None,
             length_width: 'Optional[int]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_MQTT':
        """Make (construct) packet data.

        ``type`` names the packet, and takes the keywords of its data model, every
        other refused: those of
        :class:`~pcapkit.protocols.application.mqttv5.data.Connect`,
        :class:`~pcapkit.protocols.application.mqttv5.data.ConnAck`,
        :class:`~pcapkit.protocols.application.mqttv5.data.Publish`,
        :class:`~pcapkit.protocols.application.mqttv5.data.PublishResponse`,
        :class:`~pcapkit.protocols.application.mqttv5.data.Subscribe`,
        :class:`~pcapkit.protocols.application.mqttv5.data.SubAck`,
        :class:`~pcapkit.protocols.application.mqttv5.data.Unsubscribe`,
        :class:`~pcapkit.protocols.application.mqttv5.data.UnsubAck`,
        :class:`~pcapkit.protocols.application.mqttv5.data.Empty`,
        :class:`~pcapkit.protocols.application.mqttv5.data.Disconnect` or
        :class:`~pcapkit.protocols.application.mqttv5.data.Auth`. The octets are
        then read back, so that a construction holds to the rules the class lists.
        A :obj:`str` is encoded as UTF-8, and :class:`bytes` are written verbatim.

        Args:
            type: Packet type.
            flags: Fixed-header flags of a packet other than PUBLISH; :obj:`None`
                for Table 2-2's.
            clean_start: Clean Start flag; :obj:`None` for set.
            will_qos: Will QoS; :obj:`None` for 0.
            will_retain: Will Retain flag; :obj:`None` for clear.
            reserved: CONNECT's reserved flag, or CONNACK's reserved bits;
                :obj:`None` for zero.
            keep_alive: Keep Alive; :obj:`None` for 0.
            properties: Properties, each a
                :class:`~pcapkit.protocols.application.mqttv5.data.Property`, a
                mapping of its keys, or an ``(identifier, value)`` pair; :obj:`None`
                for none, which a PUBACK, PUBREC, PUBREL, PUBCOMP, DISCONNECT or
                AUTH packet omits with its Property Length. A pair, or a mapping
                with no width keys, takes the fewest octets.
            properties_width: Octets of their Property Length; :obj:`None` for the
                fewest its value takes.
            client_id: Client Identifier; :obj:`None` for an empty one.
            will_properties: Will Properties, which set the Will Flag; :obj:`None`
                for no Will Message, or for none with one.
            will_properties_width: Octets of their Property Length, given with a
                Will Message alone; :obj:`None` for the fewest its value takes.
            will_topic: Will Topic, which sets the Will Flag.
            will_message: Will Payload, which sets the Will Flag.
            username: User Name, which sets its flag; :obj:`None` for none.
            password: Password, which sets its flag; :obj:`None` for none.
            session_present: Session Present flag; :obj:`None` for clear.
            reason: Reason Code of a CONNACK, PUBACK, PUBREC, PUBREL, PUBCOMP,
                DISCONNECT or AUTH packet; :obj:`None` for 0, which all but CONNACK
                then omit where they hold no properties either.
            dup: DUP flag; :obj:`None` for clear.
            qos: QoS level; :obj:`None` for 0.
            retain: RETAIN flag; :obj:`None` for clear.
            topic: Topic Name; :obj:`None` for an empty one.
            packet_id: Packet Identifier, which a PUBLISH packet above QoS 0 and
                every packet type from PUBACK to UNSUBACK needs.
            message: Application Message; :obj:`None` for an empty one.
            subscriptions: Topic Filters and their Subscription Options, each a
                :class:`~pcapkit.protocols.application.mqttv5.data.Subscription`,
                a mapping of its keys, or a ``(topic_filter, qos)`` pair.
            reasons: SUBACK or UNSUBACK Reason Codes.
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
                5.0; if a keyword is not its packet type's; if a value does not
                fit its field, a property has no known type, or an enumeration
                field is given a name or a :obj:`bool`; or if the octets made
                would not read back. On a construction, :meth:`read` then refuses
                those breaking a format or value rule.

        """
        if type is None:
            raise ProtocolError('MQTT v5.0: no packet type; pass type')
        type_ = self._make_index(type, Enum_PacketType, bits=4, name='packet type')
        given = {name: value for name, value in (
            ('clean_start', clean_start), ('will_qos', will_qos), ('will_retain', will_retain),
            ('reserved', reserved), ('keep_alive', keep_alive), ('properties', properties),
            ('properties_width', properties_width), ('client_id', client_id),
            ('will_properties', will_properties), ('will_properties_width', will_properties_width),
            ('will_topic', will_topic),
            ('will_message', will_message), ('username', username), ('password', password),
            ('session_present', session_present), ('reason', reason), ('dup', dup), ('qos', qos),
            ('retain', retain), ('topic', topic), ('packet_id', packet_id), ('message', message),
            ('subscriptions', subscriptions), ('reasons', reasons), ('topic_filters', topic_filters),
        ) if value is not None}
        return Schema_MQTT(data=self._make_control_packet(type_, flags, given, length_width), payload=payload)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_MQTTv5') -> 'dict[str, Any]':  # type: ignore[override]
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

    def _read_control_packet(self, data: 'bytes') -> 'Data_MQTTv5':
        """Read the Control Packet ``data`` holds.

        Args:
            data: Octets of the packet.

        Returns:
            Its data model, of its packet type.

        Raises:
            ProtocolError: If its layout does not hold, or its packet type is 0,
                reserved.

        """
        type_, flags, width, offset = self._read_fixed_header(data)
        body = data[offset:]
        if type_ == Enum_PacketType.CONNECT:
            return self._read_connect(type_, flags, body, width)
        if type_ == Enum_PacketType.CONNACK:
            return self._read_connack(type_, flags, body, width)
        if type_ == Enum_PacketType.PUBLISH:
            return self._read_publish(type_, flags, body, width)
        if type_ in MQTTV5_PUBLISH_RESPONSES:
            return self._read_publish_response(type_, flags, body, width)
        if type_ == Enum_PacketType.SUBSCRIBE:
            return self._read_subscribe(type_, flags, body, width)
        if type_ in (Enum_PacketType.SUBACK, Enum_PacketType.UNSUBACK):
            return self._read_subscribe_response(type_, flags, body, width)
        if type_ == Enum_PacketType.UNSUBSCRIBE:
            return self._read_unsubscribe(type_, flags, body, width)
        if type_ in MQTTV5_EMPTY:
            return self._read_empty(type_, flags, body, width)
        if type_ in MQTTV5_REASON_PACKETS:
            return self._read_reason_packet(type_, flags, body, width)
        raise ProtocolError(f'MQTT v5.0: invalid packet type: {int(type_)}, reserved')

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
            ProtocolError: If ``type_`` names no packet type of MQTT 5.0, or a
                keyword of ``given`` is not its maker's.

        """
        maker = self._maker_of(type_)
        if maker is None:
            raise ProtocolError(f'MQTT v5.0: invalid packet type: {int(type_)}, reserved')
        unexpected = sorted(set(given) - set(inspect.signature(maker).parameters))
        if unexpected:
            raise ProtocolError(f'MQTT v5.0: invalid keyword(s) for {type_.name}: {", ".join(unexpected)}')
        made_flags, body = maker(self, type_, flags=flags, **given)
        return self._make_fixed_header(type_, made_flags, body, width)

    @classmethod
    def _maker_of(cls, type_: 'Enum_PacketType | int') -> 'Optional[Callable[..., tuple[int, bytes]]]':
        """The maker of a packet type, whose keywords are the fields of its data model.

        Args:
            type_: Packet type.

        Returns:
            The function, called with the instance, or :obj:`None` for a packet type
            of 0, reserved.

        """
        if type_ == Enum_PacketType.CONNECT:
            return cls._make_connect
        if type_ == Enum_PacketType.CONNACK:
            return cls._make_connack
        if type_ == Enum_PacketType.PUBLISH:
            return cls._make_publish
        if type_ in MQTTV5_PUBLISH_RESPONSES:
            return cls._make_publish_response
        if type_ == Enum_PacketType.SUBSCRIBE:
            return cls._make_subscribe
        if type_ in (Enum_PacketType.SUBACK, Enum_PacketType.UNSUBACK):
            return cls._make_subscribe_response
        if type_ == Enum_PacketType.UNSUBSCRIBE:
            return cls._make_unsubscribe
        if type_ in MQTTV5_EMPTY:
            return cls._make_empty
        if type_ in MQTTV5_REASON_PACKETS:
            return cls._make_reason_packet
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
                ``MQTT`` or Protocol Version not 5.

        """
        name, offset = self._read_binary_data(body, 0, 'Protocol Name')
        if name != MQTT_PROTOCOL_NAME:
            raise ProtocolError(f'MQTT v5.0: invalid Protocol Name: {name!r}')
        level, offset = self._read_integer(body, offset, 1, 'Protocol Version')
        if level != MQTTV5_LEVEL:
            raise ProtocolError(f'MQTT v5.0: invalid Protocol Version: {level}')
        connect, offset = self._read_integer(body, offset, 1, 'Connect Flags')
        keep_alive, offset = self._read_integer(body, offset, 2, 'Keep Alive')
        properties, properties_width, offset = self._read_properties(body, offset)
        client_id, offset = self._read_binary_data(body, offset, 'Client Identifier')
        will_properties = None  # type: Optional[list[tuple[int, Any, int, Optional[int]]]]
        will_properties_width = None  # type: Optional[int]
        will_topic = will_message = username = password = None  # type: Optional[bytes]
        if connect & 0x04:
            will_properties, will_properties_width, offset = self._read_properties(body, offset)
            will_topic, offset = self._read_binary_data(body, offset, 'Will Topic')
            will_message, offset = self._read_binary_data(body, offset, 'Will Payload')
        if connect & 0x80:
            username, offset = self._read_binary_data(body, offset, 'User Name')
        if connect & 0x40:
            password, offset = self._read_binary_data(body, offset, 'Password')
        self._read_end(type_, body, offset)

        self._check_flags(type_, flags)
        self._check_connect_flags(connect)
        if will_topic is not None:
            self._check_topic_name(will_topic, 'Will Topic')
        return Data_Connect(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            clean_start=bool(connect & 0x02),
            will_qos=Enum_QoS.get(connect >> 3 & 0x03),
            will_retain=bool(connect & 0x20),
            reserved=bool(connect & 0x01),
            keep_alive=keep_alive,
            properties=self._check_properties('CONNECT', MQTTV5_PROPERTIES_CONNECT, properties),
            properties_width=properties_width,
            client_id=self._decode_utf8(client_id, 'Client Identifier'),
            will_properties=(None if will_properties is None
                             else self._check_properties('Will', MQTTV5_PROPERTIES_WILL, will_properties)),
            will_properties_width=will_properties_width,
            will_topic=None if will_topic is None else self._decode_utf8(will_topic, 'Will Topic'),
            will_message=will_message,
            username=None if username is None else self._decode_utf8(username, 'User Name'),
            password=password,
        )

    def _make_connect(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                      clean_start: 'bool' = True, will_qos: 'Enum_QoS | int' = 0, will_retain: 'bool' = False,
                      reserved: 'bool | int' = False, keep_alive: 'int' = 0, properties: 'Any' = (),
                      properties_width: 'Optional[int]' = None, client_id: 'str | bytes' = '',
                      will_properties: 'Any' = None, will_properties_width: 'Optional[int]' = None,
                      will_topic: 'Optional[str | bytes]' = None, will_message: 'Optional[bytes]' = None,
                      username: 'Optional[str | bytes]' = None,
                      password: 'Optional[bytes]' = None) -> 'tuple[int, bytes]':
        """Make a CONNECT packet; its Will Flag is set where ``will_properties``,
        ``will_topic`` or ``will_message`` is given, the others then empty.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            clean_start: Clean Start flag.
            will_qos: Will QoS.
            will_retain: Will Retain flag.
            reserved: Reserved flag.
            keep_alive: Keep Alive.
            properties: Properties.
            properties_width: Octets of their Property Length.
            client_id: Client Identifier.
            will_properties: Will Properties.
            will_properties_width: Octets of their Property Length.
            will_topic: Will Topic.
            will_message: Will Payload.
            username: User Name.
            password: Password.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        Raises:
            ProtocolError: If ``will_properties_width`` is given with no Will
                Message.

        """
        will = will_properties is not None or will_topic is not None or will_message is not None
        if will_properties_width is not None and not will:
            raise ProtocolError('MQTT v5.0: invalid CONNECT: will_properties_width with no Will Message')
        connect = (
            (username is not None) << 7 | (password is not None) << 6
            | self._make_uint(will_retain, bits=1, name='Will Retain') << 5
            | int(self._make_index(will_qos, Enum_QoS, bits=2, name='Will QoS')) << 3
            | will << 2 | self._make_uint(clean_start, bits=1, name='Clean Start') << 1
            | self._make_uint(reserved, bits=1, name='reserved flag')
        )
        body = (self._make_utf8(MQTT_PROTOCOL_NAME, 'Protocol Name') + bytes([MQTTV5_LEVEL, connect])
                + self._make_uint(keep_alive, bits=16, name='Keep Alive').to_bytes(2, 'big')
                + self._make_properties(properties, 'properties', properties_width)
                + self._make_utf8(client_id, 'Client Identifier'))
        if will:
            body += self._make_properties(() if will_properties is None else will_properties, 'will_properties',
                                          will_properties_width)
            body += self._make_utf8(b'' if will_topic is None else will_topic, 'Will Topic')
            body += self._make_binary_data(b'' if will_message is None else will_message, 'Will Payload')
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
            ProtocolError: If its layout does not hold.

        """
        acknowledge, offset = self._read_integer(body, 0, 1, 'Connect Acknowledge Flags')
        code, offset = self._read_integer(body, offset, 1, 'Connect Reason Code')
        properties, properties_width, offset = self._read_properties(body, offset)
        self._read_end(type_, body, offset)

        self._check_flags(type_, flags)
        self._check_acknowledge_flags(acknowledge, code)
        self._check_reason(type_, code, MQTTV5_REASONS_CONNACK)
        return Data_ConnAck(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            session_present=bool(acknowledge & 0x01),
            reserved=acknowledge >> 1,
            reason=Enum_ReasonCode.get(code),
            properties=self._check_properties('CONNACK', MQTTV5_PROPERTIES_CONNACK, properties),
            properties_width=properties_width,
        )

    def _make_connack(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                      session_present: 'bool' = False, reserved: 'int' = 0,
                      reason: 'Enum_ReasonCode | int' = 0, properties: 'Any' = (),
                      properties_width: 'Optional[int]' = None) -> 'tuple[int, bytes]':
        """Make a CONNACK packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            session_present: Session Present flag.
            reserved: Reserved bits 7 to 1 of the Connect Acknowledge Flags.
            reason: Connect Reason Code.
            properties: Properties.
            properties_width: Octets of their Property Length.

        Returns:
            Its fixed-header flags, and its variable header.

        """
        acknowledge = (self._make_uint(reserved, bits=7, name='reserved bits') << 1
                       | self._make_uint(session_present, bits=1, name='Session Present'))
        code = self._make_index(reason, Enum_ReasonCode, bits=8, name='Reason Code')
        return self._make_flags(type_, flags), (bytes([acknowledge, int(code)])
                                                + self._make_properties(properties, width=properties_width))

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
            ProtocolError: If it ends inside its variable header.

        """
        dup, qos, retain = bool(flags & 0x08), flags >> 1 & 0x03, bool(flags & 0x01)
        topic, offset = self._read_binary_data(body, 0, 'Topic Name')
        packet_id = None  # type: Optional[int]
        if qos:
            packet_id, offset = self._read_integer(body, offset, 2, 'Packet Identifier')
        properties, properties_width, offset = self._read_properties(body, offset)

        self._check_publish_flags(dup, qos)
        aliased = any(entry[0] == Enum_PropertyIdentifier.Topic_Alias for entry in properties)
        self._check_topic_name(topic, 'Topic Name', empty=aliased)
        if packet_id is not None:
            self._check_packet_id(type_, packet_id)
        return Data_Publish(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            dup=dup,
            qos=Enum_QoS.get(qos),
            retain=retain,
            topic=self._decode_utf8(topic, 'Topic Name'),
            packet_id=packet_id,
            properties=self._check_properties('PUBLISH', MQTTV5_PROPERTIES_PUBLISH, properties,
                                              repeatable=MQTTV5_PAIR | MQTTV5_VARIABLE_BYTE),
            properties_width=properties_width,
            message=body[offset:],
        )

    def _make_publish(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,  # pylint: disable=unused-argument
                      dup: 'bool' = False, qos: 'Enum_QoS | int' = 0, retain: 'bool' = False,
                      topic: 'str | bytes' = '', packet_id: 'Optional[int]' = None, properties: 'Any' = (),
                      properties_width: 'Optional[int]' = None, message: 'bytes' = b'') -> 'tuple[int, bytes]':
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
            properties: Properties.
            properties_width: Octets of their Property Length.
            message: Application Message.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        Raises:
            ProtocolError: If ``flags`` is given, or ``packet_id`` is given at QoS 0
                or missing at another.

        """
        if flags is not None:
            raise ProtocolError('MQTT v5.0: invalid keyword(s) for PUBLISH: flags; give dup, qos and retain')
        level = int(self._make_index(qos, Enum_QoS, bits=2, name='QoS'))
        if (packet_id is None) == bool(level):
            raise ProtocolError(f'MQTT v5.0: invalid PUBLISH: packet_id={packet_id!r} at QoS {level}')
        body = self._make_utf8(topic, 'Topic Name')
        if packet_id is not None:
            body += self._make_uint(packet_id, bits=16, name='Packet Identifier').to_bytes(2, 'big')
        made = (self._make_uint(dup, bits=1, name='DUP') << 3 | level << 1
                | self._make_uint(retain, bits=1, name='RETAIN'))
        return made, (body + self._make_properties(properties, width=properties_width)
                      + self._make_bytes(message, 'Application Message'))

    def _read_publish_response(self, type_: 'Enum_PacketType', flags: 'int',
                               body: 'bytes', width: 'int') -> 'Data_PublishResponse':
        """Read a PUBACK, PUBREC, PUBREL or PUBCOMP packet (sections 3.4 to 3.7).

        A Remaining Length of 2 omits the Reason Code, for Success, and one under 4
        the properties.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If its layout does not hold.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        code = properties = properties_width = None  # type: Optional[Any]
        if offset < len(body):
            code, offset = self._read_integer(body, offset, 1, 'Reason Code')
        if offset < len(body):
            properties, properties_width, offset = self._read_properties(body, offset)
        self._read_end(type_, body, offset)

        self._check_flags(type_, flags)
        if code is not None:
            self._check_reason(type_, code, MQTTV5_REASONS_PUBACK
                               if type_ in (Enum_PacketType.PUBACK, Enum_PacketType.PUBREC)
                               else MQTTV5_REASONS_PUBREL)
        return Data_PublishResponse(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            reason=None if code is None else Enum_ReasonCode.get(code),
            properties=(None if properties is None
                        else self._check_properties(type_.name, MQTTV5_PROPERTIES_RESPONSE, properties)),
            properties_width=properties_width,
        )

    def _make_publish_response(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                               packet_id: 'Optional[int]' = None, reason: 'Optional[Enum_ReasonCode | int]' = None,
                               properties: 'Any' = None,
                               properties_width: 'Optional[int]' = None) -> 'tuple[int, bytes]':
        """Make a PUBACK, PUBREC, PUBREL or PUBCOMP packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            reason: Reason Code; omitted where it and ``properties`` are
                :obj:`None`, and 0 where it alone is.
            properties: Properties, omitted where :obj:`None`.
            properties_width: Octets of their Property Length.

        Returns:
            Its fixed-header flags, and its variable header.

        """
        return self._make_flags(type_, flags), (self._make_packet_id(type_, packet_id)
                                                + self._make_reason(reason, properties, properties_width))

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
            ProtocolError: If it ends inside a field, or before a Topic Filter's
                Subscription Options.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        properties, properties_width, offset = self._read_properties(body, offset)
        entries = []  # type: list[tuple[bytes, int]]
        while offset < len(body):
            topic_filter, offset = self._read_binary_data(body, offset, 'Topic Filter')
            options, offset = self._read_integer(body, offset, 1, 'Subscription Options')
            entries.append((topic_filter, options))

        self._check_flags(type_, flags)
        self._check_packet_id(type_, packet_id)
        self._check_entries(type_, len(entries))
        mimic = self._mimic('value')
        subscriptions = []  # type: list[Data_Subscription]
        for topic_filter, options in entries:
            self._check_topic_filter(topic_filter)
            if options & 0xC0:
                nonconforming(f'MQTT v5.0: invalid Subscription Options: reserved bits {options >> 6:#x} set',
                              mimic=mimic)
            if options & 0x03 == 3:
                nonconforming('MQTT v5.0: invalid Maximum QoS: 3, reserved', mimic=mimic)
            if options >> 4 & 0x03 == 3:
                nonconforming('MQTT v5.0: invalid Retain Handling: 3, reserved', mimic=mimic)
            subscriptions.append(Data_Subscription(
                topic_filter=self._decode_utf8(topic_filter, 'Topic Filter'),
                qos=Enum_QoS.get(options & 0x03),
                no_local=bool(options & 0x04),
                retain_as_published=bool(options & 0x08),
                retain_handling=Enum_RetainHandling.get(options >> 4 & 0x03),
                reserved=options >> 6,
            ))
        return Data_Subscribe(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            properties=self._check_properties('SUBSCRIBE', MQTTV5_PROPERTIES_SUBSCRIBE, properties),
            properties_width=properties_width,
            subscriptions=tuple(subscriptions),
        )

    def _make_subscribe(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                        packet_id: 'Optional[int]' = None, properties: 'Any' = (),
                        properties_width: 'Optional[int]' = None,
                        subscriptions: 'Iterable[Data_Subscription | Mapping[str, Any] | tuple[Any, ...]]' = (),
                        ) -> 'tuple[int, bytes]':
        """Make a SUBSCRIBE packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            properties: Properties.
            properties_width: Octets of their Property Length.
            subscriptions: Topic Filters and their Subscription Options, each a
                data model, a mapping of its keys, or a ``(topic_filter, qos)`` pair.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        Raises:
            ProtocolError: If ``subscriptions`` is not an iterable of such entries.

        """
        body = self._make_packet_id(type_, packet_id) + self._make_properties(properties, width=properties_width)
        for entry in self._make_entries(subscriptions, 'subscriptions'):
            if isinstance(entry, Mapping):
                topic_filter = entry.get('topic_filter')
                options = (
                    self._make_uint(entry.get('reserved', 0), bits=2, name='reserved bits') << 6
                    | int(self._make_index(entry.get('retain_handling', 0), Enum_RetainHandling, bits=2,
                                           name='Retain Handling')) << 4
                    | self._make_uint(entry.get('retain_as_published', False), bits=1,
                                      name='Retain As Published') << 3
                    | self._make_uint(entry.get('no_local', False), bits=1, name='No Local') << 2
                    | int(self._make_index(entry.get('qos', 0), Enum_QoS, bits=2, name='Maximum QoS'))
                )
            elif isinstance(entry, tuple) and len(entry) == 2:
                topic_filter = entry[0]
                options = int(self._make_index(entry[1], Enum_QoS, bits=2, name='Maximum QoS'))
            else:
                raise ProtocolError(f'MQTT v5.0: invalid subscription: {entry!r}')
            body += self._make_utf8(topic_filter, 'Topic Filter') + bytes([options])
        return self._make_flags(type_, flags), body

    def _read_subscribe_response(self, type_: 'Enum_PacketType', flags: 'int',
                                 body: 'bytes', width: 'int') -> 'Data_SubAck | Data_UnsubAck':
        """Read a SUBACK or UNSUBACK packet (sections 3.9 and 3.11).

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header and payload.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If it ends inside its variable header.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        properties, properties_width, offset = self._read_properties(body, offset)
        codes = body[offset:]

        self._check_flags(type_, flags)
        allowed = MQTTV5_REASONS_SUBACK if type_ == Enum_PacketType.SUBACK else MQTTV5_REASONS_UNSUBACK
        for code in codes:
            self._check_reason(type_, code, allowed)
        model = Data_SubAck if type_ == Enum_PacketType.SUBACK else Data_UnsubAck
        return model(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            properties=self._check_properties(type_.name, MQTTV5_PROPERTIES_RESPONSE, properties),
            properties_width=properties_width,
            reasons=tuple(Enum_ReasonCode.get(code) for code in codes),
        )

    def _make_subscribe_response(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                                 packet_id: 'Optional[int]' = None, properties: 'Any' = (),
                                 properties_width: 'Optional[int]' = None,
                                 reasons: 'Iterable[Enum_ReasonCode | int]' = ()) -> 'tuple[int, bytes]':
        """Make a SUBACK or UNSUBACK packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            properties: Properties.
            properties_width: Octets of their Property Length.
            reasons: Reason Codes.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        """
        codes = bytes(int(self._make_index(code, Enum_ReasonCode, bits=8, name='Reason Code'))
                      for code in self._make_entries(reasons, 'reasons'))
        return self._make_flags(type_, flags), (self._make_packet_id(type_, packet_id)
                                                + self._make_properties(properties, width=properties_width) + codes)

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
            ProtocolError: If it ends inside a field.

        """
        packet_id, offset = self._read_integer(body, 0, 2, 'Packet Identifier')
        properties, properties_width, offset = self._read_properties(body, offset)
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
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            packet_id=packet_id,
            properties=self._check_properties('UNSUBSCRIBE', MQTTV5_PROPERTIES_UNSUBSCRIBE, properties),
            properties_width=properties_width,
            topic_filters=tuple(self._decode_utf8(topic_filter, 'Topic Filter') for topic_filter in topic_filters),
        )

    def _make_unsubscribe(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                          packet_id: 'Optional[int]' = None, properties: 'Any' = (),
                          properties_width: 'Optional[int]' = None,
                          topic_filters: 'Iterable[str | bytes]' = ()) -> 'tuple[int, bytes]':
        """Make an UNSUBSCRIBE packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            packet_id: Packet Identifier.
            properties: Properties.
            properties_width: Octets of their Property Length.
            topic_filters: Topic Filters.

        Returns:
            Its fixed-header flags, and its variable header and payload.

        """
        body = self._make_packet_id(type_, packet_id) + self._make_properties(properties, width=properties_width)
        for topic_filter in self._make_entries(topic_filters, 'topic_filters'):
            body += self._make_utf8(topic_filter, 'Topic Filter')
        return self._make_flags(type_, flags), body

    def _read_empty(self, type_: 'Enum_PacketType', flags: 'int', body: 'bytes', width: 'int') -> 'Data_Empty':
        """Read a PINGREQ or PINGRESP packet (sections 3.12 and 3.13).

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
            version=MQTTV5_LEVEL,
            type=type_,
            length=0,
            length_width=width,
            flags=flags,
        )

    def _make_empty(self, type_: 'Enum_PacketType', flags: 'Optional[int]') -> 'tuple[int, bytes]':
        """Make a PINGREQ or PINGRESP packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.

        Returns:
            Its fixed-header flags, and no octets after them.

        """
        return self._make_flags(type_, flags), b''

    def _read_reason_packet(self, type_: 'Enum_PacketType', flags: 'int',
                            body: 'bytes', width: 'int') -> 'Data_Disconnect | Data_Auth':
        """Read a DISCONNECT or AUTH packet (sections 3.14 and 3.15).

        A Remaining Length of 0 omits the Reason Code, for Success, and one under 2
        the properties, as section 3.14.2.2.1 has it for DISCONNECT.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            body: Its variable header.
            width: Octets of its Remaining Length.

        Returns:
            Its data model.

        Raises:
            ProtocolError: If its layout does not hold.

        """
        code = properties = properties_width = None  # type: Optional[Any]
        offset = 0
        if body:
            code, offset = self._read_integer(body, 0, 1, 'Reason Code')
        if offset < len(body):
            properties, properties_width, offset = self._read_properties(body, offset)
        self._read_end(type_, body, offset)

        self._check_flags(type_, flags)
        auth = type_ == Enum_PacketType.AUTH
        if auth and len(body) == 1:
            nonconforming('MQTT v5.0: invalid AUTH: a Reason Code with no Property Length',
                          mimic=self._mimic('value'))
        if code is not None:
            self._check_reason(type_, code, MQTTV5_REASONS_AUTH if auth else MQTTV5_REASONS_DISCONNECT)
        model = Data_Auth if auth else Data_Disconnect
        return model(
            version=MQTTV5_LEVEL,
            type=type_,
            length=len(body),
            length_width=width,
            flags=flags,
            reason=None if code is None else Enum_ReasonCode.get(code),
            properties=(None if properties is None else self._check_properties(
                type_.name, MQTTV5_PROPERTIES_AUTH if auth else MQTTV5_PROPERTIES_DISCONNECT, properties)),
            properties_width=properties_width,
        )

    def _make_reason_packet(self, type_: 'Enum_PacketType', flags: 'Optional[int]', *,
                            reason: 'Optional[Enum_ReasonCode | int]' = None,
                            properties: 'Any' = None,
                            properties_width: 'Optional[int]' = None) -> 'tuple[int, bytes]':
        """Make a DISCONNECT or AUTH packet.

        Args:
            type_: Packet type.
            flags: Fixed-header flags.
            reason: Reason Code; omitted where it and ``properties`` are
                :obj:`None`, and 0 where it alone is.
            properties: Properties, omitted where :obj:`None`.
            properties_width: Octets of their Property Length.

        Returns:
            Its fixed-header flags, and its variable header.

        """
        return self._make_flags(type_, flags), self._make_reason(reason, properties, properties_width)

    def _read_properties(self, body: 'bytes',
                         offset: 'int') -> 'tuple[list[tuple[int, Any, int, Optional[int]]], int, int]':
        """Read the properties at ``offset`` of ``body``, their Property Length first
        (section 2.2.2).

        Args:
            body: Octets after the fixed header.
            offset: Where the Property Length starts.

        Returns:
            Each Property Identifier, its value, a UTF-8 Encoded String's and a
            UTF-8 String Pair's still octets for :meth:`_check_properties` to decode,
            the identifier's octets, and the value's where a Variable Byte Integer;
            the octets of the Property Length; and the offset after the properties.

        Raises:
            ProtocolError: If the Property Length overruns the packet, a property
                overruns the Property Length, or a Property Identifier is not one
                Table 2-4 assigns.

        """
        size, start = self._read_variable_integer(body, offset, 'Property Length')
        end = start + size
        if end > len(body):
            raise ProtocolError(f'MQTT v5.0: invalid Property Length: {size}, where {len(body) - start} '
                                'octet(s) follow')
        chunk = body[:end]
        found = []  # type: list[tuple[int, Any, int, Optional[int]]]
        width, offset = start - offset, start
        while offset < end:
            head = offset
            identifier, offset = self._read_variable_integer(chunk, offset, 'Property Identifier',
                                                             'property_identifier')
            name = Enum_PropertyIdentifier.get(identifier).name
            value = value_width = None  # type: Any
            mark = offset
            if identifier in MQTTV5_BYTE:
                value, offset = self._read_integer(chunk, offset, 1, name)
            elif identifier in MQTTV5_TWO_BYTE:
                value, offset = self._read_integer(chunk, offset, 2, name)
            elif identifier in MQTTV5_FOUR_BYTE:
                value, offset = self._read_integer(chunk, offset, 4, name)
            elif identifier in MQTTV5_VARIABLE_BYTE:
                value, offset = self._read_variable_integer(chunk, offset, name)
                value_width = offset - mark
            elif identifier in MQTTV5_UTF8 or identifier in MQTTV5_BINARY:
                value, offset = self._read_binary_data(chunk, offset, name)
            elif identifier in MQTTV5_PAIR:
                key, offset = self._read_binary_data(chunk, offset, f'{name} name')
                item, offset = self._read_binary_data(chunk, offset, f'{name} value')
                value = (key, item)
            else:
                raise ProtocolError(f'MQTT v5.0: invalid Property Identifier: {identifier:#04x}, unassigned')
            found.append((identifier, value, mark - head, value_width))
        return found, width, end

    def _make_properties(self, value: 'Any', name: 'str' = 'properties', width: 'Optional[int]' = None) -> 'bytes':
        """Make properties, their Property Length first.

        Args:
            value: Each property, a data model, a mapping of its keys, or an
                ``(identifier, value)`` pair; a pair, or a mapping with no
                ``identifier_width`` or ``value_width``, takes the fewest octets.
            name: The keyword, for the error.
            width: Octets of the Property Length, as for
                :meth:`~pcapkit.protocols.application.mqtt.protocol.MQTT._make_variable_integer`.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If an entry is none of those, its identifier is no
                :obj:`int` of 28 bits or has no known type, its value does not
                fit the type, a width does not fit its integer, or a
                ``value_width`` is given for a value of another type.

        """
        octets = b''
        for entry in self._make_entries(value, name):
            identifier_width = value_width = None  # type: Optional[int]
            if isinstance(entry, Mapping):
                identifier, item = entry.get('identifier'), entry.get('value')
                identifier_width, value_width = entry.get('identifier_width'), entry.get('value_width')
            elif isinstance(entry, (tuple, list)) and len(entry) == 2:
                identifier, item = entry
            else:
                raise ProtocolError(f'MQTT v5.0: invalid property: {entry!r}')
            code = self._make_index(identifier, Enum_PropertyIdentifier, bits=28, name='Property Identifier')
            label = Enum_PropertyIdentifier.get(int(code)).name
            if value_width is not None and code not in MQTTV5_VARIABLE_BYTE:
                raise ProtocolError(f'MQTT v5.0: invalid {label}: value_width={value_width!r}, for a value of '
                                    'no Variable Byte Integer')
            if code in MQTTV5_BYTE:
                made = self._make_uint(item, bits=8, name=label).to_bytes(1, 'big')
            elif code in MQTTV5_TWO_BYTE:
                made = self._make_uint(item, bits=16, name=label).to_bytes(2, 'big')
            elif code in MQTTV5_FOUR_BYTE:
                made = self._make_uint(item, bits=32, name=label).to_bytes(4, 'big')
            elif code in MQTTV5_VARIABLE_BYTE:
                made = self._make_variable_integer(item, label, value_width)
            elif code in MQTTV5_UTF8:
                made = self._make_utf8(item, label)
            elif code in MQTTV5_BINARY:
                made = self._make_binary_data(item, label)
            elif code in MQTTV5_PAIR:
                if not isinstance(item, (tuple, list)) or len(item) != 2:
                    raise ProtocolError(f'MQTT v5.0: invalid {label}: must be a (name, value) pair, not {item!r}')
                made = self._make_utf8(item[0], f'{label} name') + self._make_utf8(item[1], f'{label} value')
            else:
                raise ProtocolError(f'MQTT v5.0: invalid Property Identifier: {int(code):#04x}, unassigned')
            octets += self._make_variable_integer(code, 'Property Identifier', identifier_width) + made
        return self._make_variable_integer(len(octets), 'Property Length', width) + octets

    def _check_properties(self, packet: 'str', allowed: 'frozenset[Enum_PropertyIdentifier]',
                          found: 'list[tuple[int, Any, int, Optional[int]]]', *,
                          repeatable: 'frozenset[Enum_PropertyIdentifier]' = MQTTV5_PAIR,
                          ) -> 'tuple[Data_Property, ...]':
        """Check and decode the properties :meth:`_read_properties` read.

        Args:
            packet: The packet, or ``'Will'`` for Will Properties, for the warning.
            allowed: The properties it takes.
            found: Each Property Identifier, its value, and their octets.
            repeatable: The properties it may take more than once.

        Returns:
            Their data models.

        """
        mimic = self._mimic('value')
        seen = set()  # type: set[int]
        properties = []  # type: list[Data_Property]
        for code, value, identifier_width, value_width in found:
            identifier = Enum_PropertyIdentifier.get(code)
            if identifier not in allowed:
                nonconforming(f'MQTT v5.0: invalid {packet} property: {identifier.name}', mimic=mimic)
            elif code in seen and identifier not in repeatable:
                nonconforming(f'MQTT v5.0: invalid {packet} property: {identifier.name} more than once', mimic=mimic)
            seen.add(code)
            if identifier in MQTTV5_BYTE and value > 1:
                nonconforming(f'MQTT v5.0: invalid {identifier.name}: {value}, not 0 or 1', mimic=mimic)
            if identifier in MQTTV5_NON_ZERO and not value:
                nonconforming(f'MQTT v5.0: invalid {identifier.name}: 0', mimic=mimic)
            if identifier in MQTTV5_UTF8:
                value = self._decode_utf8(value, identifier.name)
            elif identifier in MQTTV5_PAIR:
                value = (self._decode_utf8(value[0], f'{identifier.name} name'),
                         self._decode_utf8(value[1], f'{identifier.name} value'))
            properties.append(Data_Property(identifier=identifier, value=value,
                                            identifier_width=identifier_width, value_width=value_width))
        return tuple(properties)

    def _make_reason(self, reason: 'Optional[Enum_ReasonCode | int]', properties: 'Any',
                     width: 'Optional[int]' = None) -> 'bytes':
        """Make a Reason Code and properties either may omit.

        Args:
            reason: Reason Code; omitted where it and ``properties`` are
                :obj:`None`, and 0 where it alone is.
            properties: Properties, omitted where :obj:`None`.
            width: Octets of their Property Length, given with ``properties``
                alone.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If ``width`` is given with no ``properties``.

        """
        if properties is None and width is not None:
            raise ProtocolError(f'MQTT v5.0: invalid properties_width: {width!r}, with no properties')
        if reason is None and properties is None:
            return b''
        code = self._make_index(0 if reason is None else reason, Enum_ReasonCode, bits=8, name='Reason Code')
        return bytes([int(code)]) + (b'' if properties is None else self._make_properties(properties, width=width))

    def _check_reason(self, type_: 'Enum_PacketType', code: 'int', allowed: 'frozenset[int]') -> 'None':
        """Check a Reason Code, which must be one Table 2-6 gives its packet.

        Args:
            type_: Packet type.
            code: Reason Code.
            allowed: The Reason Codes the packet takes.

        """
        if code not in allowed:
            nonconforming(f'MQTT v5.0: invalid {type_.name} Reason Code: {code:#04x}', mimic=self._mimic('value'))

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names.

        Args:
            site: The rule broken: ``'value'``, ``'empty'`` for an empty Topic Name
                or Topic Filter, ``'publish_qos'`` for a PUBLISH packet of QoS 3,
                ``'property_identifier'`` for a Property Identifier of more octets
                than its value takes, or ``'variable_integer'`` for another
                Variable Byte Integer of more.

        Returns:
            ``'accept'`` where the engine reads and builds the value silently, as
            :data:`~pcapkit.protocols.application.mqttv5.const.MQTTV5_MIMIC_ACCEPT`
            lists them: ``dissect_mqtt`` in
            :file:`epan/dissectors/packet-mqtt.c` checks none of the rules but an
            empty topic, which ``ei_illegal_length`` flags, and reads a Property
            Identifier as one octet; :obj:`None` where it flags the value or has
            no layout for it, as Scapy reads MQTT 3.1.1's layouts alone and DPKT
            has no MQTT layer.

        """
        return 'accept' if config.MIMIC in MQTTV5_MIMIC_ACCEPT[site] else None
