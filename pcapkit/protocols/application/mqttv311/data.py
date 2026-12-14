# -*- coding: utf-8 -*-
"""data models for MQTT Version 3.1.1

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.application.mqtt.data import MQTT as Data_MQTT
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from typing import Optional

    from pcapkit.const.mqtt.connect_return_code import ConnectReturnCode as Enum_ConnectReturnCode
    from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType
    from pcapkit.const.mqtt.qos import QoS as Enum_QoS
    from pcapkit.const.mqtt.subscribe_return_code import \
        SubscribeReturnCode as Enum_SubscribeReturnCode

__all__ = [
    'MQTTv311',
    'Connect', 'ConnAck', 'Publish', 'Acknowledgement', 'Subscription', 'Subscribe', 'SubAck',
    'Unsubscribe', 'Empty',
]


class MQTTv311(Data_MQTT):
    """Data model for an MQTT Version 3.1.1 Control Packet, which each packet type's extends."""


@info_final
class Connect(MQTTv311):
    """Data model for a CONNECT packet (section 3.1)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Clean Session flag.
    clean_session: 'bool'
    #: Will QoS.
    will_qos: 'Enum_QoS'
    #: Will Retain flag.
    will_retain: 'bool'
    #: Reserved flag, bit 0 of the Connect Flags.
    reserved: 'bool'
    #: Keep Alive, in seconds.
    keep_alive: 'int'
    #: Client Identifier, as :class:`bytes` where it is not well-formed UTF-8.
    client_id: 'str | bytes'
    #: Will Topic, where the Will Flag is set.
    will_topic: 'Optional[str | bytes]'
    #: Will Message, where the Will Flag is set.
    will_message: 'Optional[bytes]'
    #: User Name, where the User Name Flag is set.
    username: 'Optional[str | bytes]'
    #: Password, where the Password Flag is set.
    password: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', clean_session: 'bool', will_qos: 'Enum_QoS', will_retain: 'bool', reserved: 'bool', keep_alive: 'int', client_id: 'str | bytes', will_topic: 'Optional[str | bytes]', will_message: 'Optional[bytes]', username: 'Optional[str | bytes]', password: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ConnAck(MQTTv311):
    """Data model for a CONNACK packet (section 3.2)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Session Present flag.
    session_present: 'bool'
    #: Reserved bits 7 to 1 of the Connect Acknowledge Flags.
    reserved: 'int'
    #: Connect Return code.
    return_code: 'Enum_ConnectReturnCode'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', session_present: 'bool', reserved: 'int', return_code: 'Enum_ConnectReturnCode') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Publish(MQTTv311):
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
    #: Application Message.
    message: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', dup: 'bool', qos: 'Enum_QoS', retain: 'bool', topic: 'str | bytes', packet_id: 'Optional[int]', message: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Acknowledgement(MQTTv311):
    """Data model for a PUBACK, PUBREC, PUBREL, PUBCOMP or UNSUBACK packet, its
    Packet Identifier alone (sections 3.4 to 3.7 and 3.11)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Subscription(Data):
    """Data model for a Topic Filter of a SUBSCRIBE packet and its Requested QoS (section 3.8.3)."""

    #: Topic Filter, as :class:`bytes` where it is not well-formed UTF-8.
    topic_filter: 'str | bytes'
    #: Requested QoS.
    qos: 'Enum_QoS'
    #: Reserved bits 7 to 2 of the Requested QoS octet.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, topic_filter: 'str | bytes', qos: 'Enum_QoS', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Subscribe(MQTTv311):
    """Data model for a SUBSCRIBE packet (section 3.8)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Topic Filters, with their Requested QoS.
    subscriptions: 'tuple[Subscription, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', subscriptions: 'tuple[Subscription, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SubAck(MQTTv311):
    """Data model for a SUBACK packet (section 3.9)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Return Codes, one per Topic Filter subscribed to.
    return_codes: 'tuple[Enum_SubscribeReturnCode, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', return_codes: 'tuple[Enum_SubscribeReturnCode, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Unsubscribe(MQTTv311):
    """Data model for an UNSUBSCRIBE packet (section 3.10)."""

    #: Fixed-header flags.
    flags: 'int'
    #: Packet Identifier.
    packet_id: 'int'
    #: Topic Filters, as :class:`bytes` where one is not well-formed UTF-8.
    topic_filters: 'tuple[str | bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int', packet_id: 'int', topic_filters: 'tuple[str | bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Empty(MQTTv311):
    """Data model for a PINGREQ, PINGRESP or DISCONNECT packet, its fixed header
    alone (sections 3.12 to 3.14)."""

    #: Fixed-header flags.
    flags: 'int'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_PacketType', length: 'int', length_width: 'int', flags: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
