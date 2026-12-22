# -*- coding: utf-8 -*-
"""constants for MQTT Version 5.0

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType
from pcapkit.const.mqtt.property_identifier import PropertyIdentifier as Enum_PropertyIdentifier

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'MQTTV5_LEVEL', 'MQTTV5_PUBLISH_RESPONSES', 'MQTTV5_EMPTY', 'MQTTV5_REASON_PACKETS',
    'MQTTV5_BYTE', 'MQTTV5_TWO_BYTE', 'MQTTV5_FOUR_BYTE', 'MQTTV5_VARIABLE_BYTE', 'MQTTV5_UTF8',
    'MQTTV5_BINARY', 'MQTTV5_PAIR', 'MQTTV5_NON_ZERO',
    'MQTTV5_PROPERTIES_CONNECT', 'MQTTV5_PROPERTIES_WILL', 'MQTTV5_PROPERTIES_CONNACK',
    'MQTTV5_PROPERTIES_PUBLISH', 'MQTTV5_PROPERTIES_RESPONSE', 'MQTTV5_PROPERTIES_SUBSCRIBE',
    'MQTTV5_PROPERTIES_UNSUBSCRIBE', 'MQTTV5_PROPERTIES_DISCONNECT', 'MQTTV5_PROPERTIES_AUTH',
    'MQTTV5_REASONS_CONNACK', 'MQTTV5_REASONS_PUBACK', 'MQTTV5_REASONS_PUBREL', 'MQTTV5_REASONS_SUBACK',
    'MQTTV5_REASONS_UNSUBACK', 'MQTTV5_REASONS_DISCONNECT', 'MQTTV5_REASONS_AUTH',
    'MQTTV5_MIMIC_ACCEPT',
]

#: The Protocol Version of MQTT Version 5.0 (section 3.1.2.2).
MQTTV5_LEVEL = 5
#: The packet types whose variable header is a Packet Identifier, then a Reason
#: Code and properties either may omit (sections 3.4 to 3.7).
MQTTV5_PUBLISH_RESPONSES = frozenset({Enum_PacketType.PUBACK, Enum_PacketType.PUBREC, Enum_PacketType.PUBREL,
                                      Enum_PacketType.PUBCOMP})
#: The packet types with no variable header and no payload (sections 3.12 and 3.13).
MQTTV5_EMPTY = frozenset({Enum_PacketType.PINGREQ, Enum_PacketType.PINGRESP})
#: The packet types whose variable header is a Reason Code and properties either
#: may omit (sections 3.14 and 3.15).
MQTTV5_REASON_PACKETS = frozenset({Enum_PacketType.DISCONNECT, Enum_PacketType.AUTH})

#: The Byte properties of Table 2-4 (sections 1.5 and 2.2.2.2), whose value is 0
#: or 1 for every such property.
MQTTV5_BYTE = frozenset({
    Enum_PropertyIdentifier.Payload_Format_Indicator, Enum_PropertyIdentifier.Request_Problem_Information,
    Enum_PropertyIdentifier.Request_Response_Information, Enum_PropertyIdentifier.Maximum_QoS,
    Enum_PropertyIdentifier.Retain_Available, Enum_PropertyIdentifier.Wildcard_Subscription_Available,
    Enum_PropertyIdentifier.Subscription_Identifier_Available,
    Enum_PropertyIdentifier.Shared_Subscription_Available,
})
#: The Two Byte Integer properties.
MQTTV5_TWO_BYTE = frozenset({
    Enum_PropertyIdentifier.Server_Keep_Alive, Enum_PropertyIdentifier.Receive_Maximum,
    Enum_PropertyIdentifier.Topic_Alias_Maximum, Enum_PropertyIdentifier.Topic_Alias,
})
#: The Four Byte Integer properties.
MQTTV5_FOUR_BYTE = frozenset({
    Enum_PropertyIdentifier.Message_Expiry_Interval, Enum_PropertyIdentifier.Session_Expiry_Interval,
    Enum_PropertyIdentifier.Will_Delay_Interval, Enum_PropertyIdentifier.Maximum_Packet_Size,
})
#: The Variable Byte Integer properties.
MQTTV5_VARIABLE_BYTE = frozenset({Enum_PropertyIdentifier.Subscription_Identifier})
#: The UTF-8 Encoded String properties.
MQTTV5_UTF8 = frozenset({
    Enum_PropertyIdentifier.Content_Type, Enum_PropertyIdentifier.Response_Topic,
    Enum_PropertyIdentifier.Assigned_Client_Identifier, Enum_PropertyIdentifier.Authentication_Method,
    Enum_PropertyIdentifier.Response_Information, Enum_PropertyIdentifier.Server_Reference,
    Enum_PropertyIdentifier.Reason_String,
})
#: The Binary Data properties.
MQTTV5_BINARY = frozenset({Enum_PropertyIdentifier.Correlation_Data, Enum_PropertyIdentifier.Authentication_Data})
#: The UTF-8 String Pair properties.
MQTTV5_PAIR = frozenset({Enum_PropertyIdentifier.User_Property})
#: The properties whose value must not be 0 (sections 3.1.2.11.3, 3.1.2.11.4,
#: 3.3.2.3.4 and 3.3.2.3.8).
MQTTV5_NON_ZERO = frozenset({
    Enum_PropertyIdentifier.Receive_Maximum, Enum_PropertyIdentifier.Maximum_Packet_Size,
    Enum_PropertyIdentifier.Topic_Alias, Enum_PropertyIdentifier.Subscription_Identifier,
})

#: The properties a CONNECT packet takes, as Table 2-4 gives them.
MQTTV5_PROPERTIES_CONNECT = frozenset({
    Enum_PropertyIdentifier.Session_Expiry_Interval, Enum_PropertyIdentifier.Authentication_Method,
    Enum_PropertyIdentifier.Authentication_Data, Enum_PropertyIdentifier.Request_Problem_Information,
    Enum_PropertyIdentifier.Request_Response_Information, Enum_PropertyIdentifier.Receive_Maximum,
    Enum_PropertyIdentifier.Topic_Alias_Maximum, Enum_PropertyIdentifier.User_Property,
    Enum_PropertyIdentifier.Maximum_Packet_Size,
})
#: The properties a CONNECT packet's Will Properties take.
MQTTV5_PROPERTIES_WILL = frozenset({
    Enum_PropertyIdentifier.Payload_Format_Indicator, Enum_PropertyIdentifier.Message_Expiry_Interval,
    Enum_PropertyIdentifier.Content_Type, Enum_PropertyIdentifier.Response_Topic,
    Enum_PropertyIdentifier.Correlation_Data, Enum_PropertyIdentifier.Will_Delay_Interval,
    Enum_PropertyIdentifier.User_Property,
})
#: The properties a CONNACK packet takes.
MQTTV5_PROPERTIES_CONNACK = frozenset({
    Enum_PropertyIdentifier.Session_Expiry_Interval, Enum_PropertyIdentifier.Assigned_Client_Identifier,
    Enum_PropertyIdentifier.Server_Keep_Alive, Enum_PropertyIdentifier.Authentication_Method,
    Enum_PropertyIdentifier.Authentication_Data, Enum_PropertyIdentifier.Response_Information,
    Enum_PropertyIdentifier.Server_Reference, Enum_PropertyIdentifier.Reason_String,
    Enum_PropertyIdentifier.Receive_Maximum, Enum_PropertyIdentifier.Topic_Alias_Maximum,
    Enum_PropertyIdentifier.Maximum_QoS, Enum_PropertyIdentifier.Retain_Available,
    Enum_PropertyIdentifier.User_Property, Enum_PropertyIdentifier.Maximum_Packet_Size,
    Enum_PropertyIdentifier.Wildcard_Subscription_Available,
    Enum_PropertyIdentifier.Subscription_Identifier_Available,
    Enum_PropertyIdentifier.Shared_Subscription_Available,
})
#: The properties a PUBLISH packet takes.
MQTTV5_PROPERTIES_PUBLISH = frozenset({
    Enum_PropertyIdentifier.Payload_Format_Indicator, Enum_PropertyIdentifier.Message_Expiry_Interval,
    Enum_PropertyIdentifier.Content_Type, Enum_PropertyIdentifier.Response_Topic,
    Enum_PropertyIdentifier.Correlation_Data, Enum_PropertyIdentifier.Subscription_Identifier,
    Enum_PropertyIdentifier.Topic_Alias, Enum_PropertyIdentifier.User_Property,
})
#: The properties a PUBACK, PUBREC, PUBREL, PUBCOMP, SUBACK or UNSUBACK packet takes.
MQTTV5_PROPERTIES_RESPONSE = frozenset({Enum_PropertyIdentifier.Reason_String, Enum_PropertyIdentifier.User_Property})
#: The properties a SUBSCRIBE packet takes.
MQTTV5_PROPERTIES_SUBSCRIBE = frozenset({Enum_PropertyIdentifier.Subscription_Identifier,
                                         Enum_PropertyIdentifier.User_Property})
#: The properties an UNSUBSCRIBE packet takes.
MQTTV5_PROPERTIES_UNSUBSCRIBE = frozenset({Enum_PropertyIdentifier.User_Property})
#: The properties a DISCONNECT packet takes.
MQTTV5_PROPERTIES_DISCONNECT = frozenset({
    Enum_PropertyIdentifier.Session_Expiry_Interval, Enum_PropertyIdentifier.Server_Reference,
    Enum_PropertyIdentifier.Reason_String, Enum_PropertyIdentifier.User_Property,
})
#: The properties an AUTH packet takes.
MQTTV5_PROPERTIES_AUTH = frozenset({
    Enum_PropertyIdentifier.Authentication_Method, Enum_PropertyIdentifier.Authentication_Data,
    Enum_PropertyIdentifier.Reason_String, Enum_PropertyIdentifier.User_Property,
})

#: The Reason Codes a CONNACK packet takes, as Table 2-6 gives them.
MQTTV5_REASONS_CONNACK = frozenset({0x00, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8C,
                                    0x90, 0x95, 0x97, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9F})
#: The Reason Codes a PUBACK or PUBREC packet takes.
MQTTV5_REASONS_PUBACK = frozenset({0x00, 0x10, 0x80, 0x83, 0x87, 0x90, 0x91, 0x97, 0x99})
#: The Reason Codes a PUBREL or PUBCOMP packet takes.
MQTTV5_REASONS_PUBREL = frozenset({0x00, 0x92})
#: The Reason Codes a SUBACK packet takes.
MQTTV5_REASONS_SUBACK = frozenset({0x00, 0x01, 0x02, 0x80, 0x83, 0x87, 0x8F, 0x91, 0x97, 0x9E, 0xA1, 0xA2})
#: The Reason Codes an UNSUBACK packet takes.
MQTTV5_REASONS_UNSUBACK = frozenset({0x00, 0x11, 0x80, 0x83, 0x87, 0x8F, 0x91})
#: The Reason Codes a DISCONNECT packet takes.
MQTTV5_REASONS_DISCONNECT = frozenset({0x00, 0x04, 0x80, 0x81, 0x82, 0x83, 0x87, 0x89, 0x8B, 0x8C, 0x8D, 0x8E,
                                       0x8F, 0x90, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C,
                                       0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2})
#: The Reason Codes an AUTH packet takes.
MQTTV5_REASONS_AUTH = frozenset({0x00, 0x18, 0x19})

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of MQTT 5.0 breaking a rule; any other engine is as
#: unset there, as the MQTTv5 page's Mimic Mode table says.
MQTTV5_MIMIC_ACCEPT = {
    'value': frozenset({'wireshark'}),
    'empty': frozenset(),
    'publish_qos': frozenset({'wireshark'}),
    'variable_integer': frozenset({'wireshark'}),
    'property_identifier': frozenset(),
}  # type: dict[str, frozenset[str]]

#: Each site's verdicts, ``{site: {engine: verdict}}``, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: ``'accept'``
#: for the engines of :data:`MQTTV5_MIMIC_ACCEPT` (:issue:`4198`). A site is
#: ``'empty'``, an empty Topic Name or Topic Filter; ``'publish_qos'``, a PUBLISH
#: packet of QoS 3; ``'property_identifier'``, a Property Identifier of more octets
#: than its value takes; ``'variable_integer'``, another Variable Byte Integer of
#: more; or ``'value'``, any other rule. Wireshark's ``dissect_mqtt``
#: (:file:`dissectors/packet-mqtt.c`) checks none but an empty topic, which
#: ``ei_illegal_length`` flags, and reads a Property Identifier as one octet;
#: Scapy reads MQTT 3.1.1's layouts alone, and DPKT has no MQTT layer.
_MQTTV5_MIMIC = {
    site: dict.fromkeys(engines, 'accept') for site, engines in MQTTV5_MIMIC_ACCEPT.items()
}  # type: dict[str, dict[str, Verdict]]
