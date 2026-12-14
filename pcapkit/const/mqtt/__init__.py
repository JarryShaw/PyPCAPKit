# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.mqtt.protocol.MQTT` Constant Enumerations
======================================================================================

.. module:: pcapkit.const.mqtt

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTT` implementations. Available
enumerations include:

.. list-table::

   * - :class:`MQTT_PacketType <pcapkit.const.mqtt.packet_type.PacketType>`
     - MQTT Control Packet Types [*]_
   * - :class:`MQTT_QoS <pcapkit.const.mqtt.qos.QoS>`
     - MQTT Quality of Service Levels [*]_
   * - :class:`MQTT_ConnectReturnCode <pcapkit.const.mqtt.connect_return_code.ConnectReturnCode>`
     - MQTT Connect Return Codes [*]_
   * - :class:`MQTT_SubscribeReturnCode <pcapkit.const.mqtt.subscribe_return_code.SubscribeReturnCode>`
     - MQTT Subscribe Return Codes [*]_
   * - :class:`MQTT_ReasonCode <pcapkit.const.mqtt.reason_code.ReasonCode>`
     - MQTT Reason Codes [*]_
   * - :class:`MQTT_PropertyIdentifier <pcapkit.const.mqtt.property_identifier.PropertyIdentifier>`
     - MQTT Property Identifiers [*]_
   * - :class:`MQTT_RetainHandling <pcapkit.const.mqtt.retain_handling.RetainHandling>`
     - MQTT Retain Handling Options [*]_

.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901022
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc398718099
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc385349256
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc384800444
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901031
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901029
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901169

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.mqtt.connect_return_code import ConnectReturnCode as MQTT_ConnectReturnCode
    from pcapkit.const.mqtt.packet_type import PacketType as MQTT_PacketType
    from pcapkit.const.mqtt.property_identifier import PropertyIdentifier as MQTT_PropertyIdentifier
    from pcapkit.const.mqtt.qos import QoS as MQTT_QoS
    from pcapkit.const.mqtt.reason_code import ReasonCode as MQTT_ReasonCode
    from pcapkit.const.mqtt.retain_handling import RetainHandling as MQTT_RetainHandling
    from pcapkit.const.mqtt.subscribe_return_code import \
        SubscribeReturnCode as MQTT_SubscribeReturnCode

__all__ = ['MQTT_PacketType', 'MQTT_QoS', 'MQTT_ConnectReturnCode', 'MQTT_SubscribeReturnCode',
           'MQTT_ReasonCode', 'MQTT_PropertyIdentifier', 'MQTT_RetainHandling']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'MQTT_PacketType': ('packet_type', 'PacketType'),
    'MQTT_QoS': ('qos', 'QoS'),
    'MQTT_ConnectReturnCode': ('connect_return_code', 'ConnectReturnCode'),
    'MQTT_SubscribeReturnCode': ('subscribe_return_code', 'SubscribeReturnCode'),
    'MQTT_ReasonCode': ('reason_code', 'ReasonCode'),
    'MQTT_PropertyIdentifier': ('property_identifier', 'PropertyIdentifier'),
    'MQTT_RetainHandling': ('retain_handling', 'RetainHandling'),
})
