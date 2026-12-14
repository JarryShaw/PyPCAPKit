# -*- coding: utf-8 -*-
"""data models for MQTT Version 5.0

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.application.mqtt.data import MQTT as Data_MQTT
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from typing import Optional

    from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType
    from pcapkit.const.mqtt.property_identifier import PropertyIdentifier as Enum_PropertyIdentifier
    from pcapkit.const.mqtt.qos import QoS as Enum_QoS
    from pcapkit.const.mqtt.reason_code import ReasonCode as Enum_ReasonCode
    from pcapkit.const.mqtt.retain_handling import RetainHandling as Enum_RetainHandling

__all__ = [
    'MQTTv5',
    'Property', 'Connect', 'ConnAck', 'Publish', 'PublishResponse', 'Subscription', 'Subscribe', 'SubAck',
    'Unsubscribe', 'UnsubAck', 'Empty', 'Disconnect', 'Auth',
]


class MQTTv5(Data_MQTT):
    """Data model for an MQTT Version 5.0 Control Packet, which each packet type's extends."""


@info_final
class Property(Data):
    """Data model for a property (section 2.2.2)."""

    #: Property Identifier.
    identifier: 'Enum_PropertyIdentifier'
    #: Its value, an :obj:`int`, a UTF-8 Encoded String, as :class:`bytes` where it
    #: is not well-formed UTF-8, Binary Data, or a UTF-8 String Pair, its name and
    #: its value.
    value: 'int | str | bytes | tuple[str | bytes, str | bytes]'
    #: Octets of its Property Identifier, more than the fewest it takes where the
    #: packet holds them so.
    identifier_width: 'int'
    #: Octets of its value, more than the fewest it takes where the packet holds
    #: them so, if a Variable Byte Integer; :obj:`None` otherwise.
    value_width: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, identifier: 'Enum_PropertyIdentifier', value: 'int | str | bytes | tuple[str | bytes, str | bytes]', identifier_width: 'int', value_width: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Connect(MQTTv5):
    """Data model for a CONNECT packet (section 3.1)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Clean Start flag.
    clean_start: 'bool'
    #: Will QoS.
    will_qos: 'Enum_QoS'
    #: Will Retain flag.
    will_retain: 'bool'
    #: Reserved flag, bit 0 of the Connect Flags.
    reserved: 'bool'
    #: Keep Alive, in seconds.
    keep_alive: 'int'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'
    #: Client Identifier, as :class:`bytes` where it is not well-formed UTF-8.
    client_id: 'str | bytes'
    #: Will Properties, where the Will Flag is set.
    will_properties: 'Optional[tuple[Property, ...]]'
    #: Octets of their Property Length, as for :attr:`properties_width`, where
    #: the Will Flag is set.
    will_properties_width: 'Optional[int]'
    #: Will Topic, where the Will Flag is set.
    will_topic: 'Optional[str | bytes]'
    #: Will Payload, where the Will Flag is set.
    will_message: 'Optional[bytes]'
    #: User Name, where the User Name Flag is set.
    username: 'Optional[str | bytes]'
    #: Password, where the Password Flag is set.
    password: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', clean_start: 'bool', will_qos: 'Enum_QoS', will_retain: 'bool', reserved: 'bool', keep_alive: 'int', properties: 'tuple[Property, ...]', properties_width: 'int', client_id: 'str | bytes', will_properties: 'Optional[tuple[Property, ...]]', will_properties_width: 'Optional[int]', will_topic: 'Optional[str | bytes]', will_message: 'Optional[bytes]', username: 'Optional[str | bytes]', password: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ConnAck(MQTTv5):
    """Data model for a CONNACK packet (section 3.2)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Session Present flag.
    session_present: 'bool'
    #: Reserved bits 7 to 1 of the Connect Acknowledge Flags.
    reserved: 'int'
    #: Connect Reason Code.
    reason: 'Enum_ReasonCode'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', session_present: 'bool', reserved: 'int', reason: 'Enum_ReasonCode', properties: 'tuple[Property, ...]', properties_width: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Publish(MQTTv5):
    """Data model for a PUBLISH packet (section 3.3)."""

    #: DUP flag.
    dup: 'bool'
    #: QoS level.
    qos: 'Enum_QoS'
    #: RETAIN flag.
    retain: 'bool'
    #: Topic Name, as :class:`bytes` where it is not well-formed UTF-8.
    topic: 'str | bytes'
    #: Packet Identifier, at a QoS above 0.
    packet_id: 'Optional[int]'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'
    #: Application Message.
    message: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', dup: 'bool', qos: 'Enum_QoS', retain: 'bool', topic: 'str | bytes', packet_id: 'Optional[int]', properties: 'tuple[Property, ...]', properties_width: 'int', message: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PublishResponse(MQTTv5):
    """Data model for a PUBACK, PUBREC, PUBREL or PUBCOMP packet (sections 3.4 to 3.7)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Reason Code, :obj:`None` where the Remaining Length of 2 omits it for
    #: Success.
    reason: 'Optional[Enum_ReasonCode]'
    #: Properties, :obj:`None` where the Remaining Length, under 4, omits them.
    properties: 'Optional[tuple[Property, ...]]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so; :obj:`None` where the properties are omitted.
    properties_width: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', reason: 'Optional[Enum_ReasonCode]', properties: 'Optional[tuple[Property, ...]]', properties_width: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Subscription(Data):
    """Data model for a Topic Filter of a SUBSCRIBE packet and its Subscription
    Options (section 3.8.3)."""

    #: Topic Filter, as :class:`bytes` where it is not well-formed UTF-8.
    topic_filter: 'str | bytes'
    #: Maximum QoS.
    qos: 'Enum_QoS'
    #: No Local option.
    no_local: 'bool'
    #: Retain As Published option.
    retain_as_published: 'bool'
    #: Retain Handling option.
    retain_handling: 'Enum_RetainHandling'
    #: Reserved bits 7 and 6 of the Subscription Options.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, topic_filter: 'str | bytes', qos: 'Enum_QoS', no_local: 'bool', retain_as_published: 'bool', retain_handling: 'Enum_RetainHandling', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Subscribe(MQTTv5):
    """Data model for a SUBSCRIBE packet (section 3.8)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'
    #: Topic Filters, with their Subscription Options.
    subscriptions: 'tuple[Subscription, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', properties: 'tuple[Property, ...]', properties_width: 'int', subscriptions: 'tuple[Subscription, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SubAck(MQTTv5):
    """Data model for a SUBACK packet (section 3.9)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'
    #: Reason Codes, one per Topic Filter subscribed to.
    reasons: 'tuple[Enum_ReasonCode, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', properties: 'tuple[Property, ...]', properties_width: 'int', reasons: 'tuple[Enum_ReasonCode, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Unsubscribe(MQTTv5):
    """Data model for an UNSUBSCRIBE packet (section 3.10)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'
    #: Topic Filters, as :class:`bytes` where one is not well-formed UTF-8.
    topic_filters: 'tuple[str | bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', properties: 'tuple[Property, ...]', properties_width: 'int', topic_filters: 'tuple[str | bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnsubAck(MQTTv5):
    """Data model for an UNSUBACK packet (section 3.11)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Properties.
    properties: 'tuple[Property, ...]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so.
    properties_width: 'int'
    #: Reason Codes, one per Topic Filter unsubscribed from.
    reasons: 'tuple[Enum_ReasonCode, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', properties: 'tuple[Property, ...]', properties_width: 'int', reasons: 'tuple[Enum_ReasonCode, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Empty(MQTTv5):
    """Data model for a PINGREQ or PINGRESP packet, its fixed header alone
    (sections 3.12 and 3.13)."""

    #: Fixed-header flags.
    flags: 'int'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Disconnect(MQTTv5):
    """Data model for a DISCONNECT packet (section 3.14)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Disconnect Reason Code, :obj:`None` where the Remaining Length of 0 omits it
    #: for Normal disconnection.
    reason: 'Optional[Enum_ReasonCode]'
    #: Properties, :obj:`None` where the Remaining Length, under 2, omits them.
    properties: 'Optional[tuple[Property, ...]]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so; :obj:`None` where the properties are omitted.
    properties_width: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', reason: 'Optional[Enum_ReasonCode]', properties: 'Optional[tuple[Property, ...]]', properties_width: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Auth(MQTTv5):
    """Data model for an AUTH packet (section 3.15)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Authenticate Reason Code, :obj:`None` where the Remaining Length of 0 omits
    #: it for Success.
    reason: 'Optional[Enum_ReasonCode]'
    #: Properties, :obj:`None` where the Remaining Length omits them.
    properties: 'Optional[tuple[Property, ...]]'
    #: Octets of their Property Length, more than the fewest its value takes where
    #: the packet holds them so; :obj:`None` where the properties are omitted.
    properties_width: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', reason: 'Optional[Enum_ReasonCode]', properties: 'Optional[tuple[Property, ...]]', properties_width: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
