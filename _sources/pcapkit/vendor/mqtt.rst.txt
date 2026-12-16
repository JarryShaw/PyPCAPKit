==========================================================================
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTT` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.mqtt

.. list-table::

   * - :class:`MQTT_PacketType <pcapkit.vendor.mqtt.packet_type.PacketType>`
     - MQTT Control Packet Types [*]_
   * - :class:`MQTT_QoS <pcapkit.vendor.mqtt.qos.QoS>`
     - MQTT Quality of Service Levels [*]_
   * - :class:`MQTT_ConnectReturnCode <pcapkit.vendor.mqtt.connect_return_code.ConnectReturnCode>`
     - MQTT Connect Return Codes [*]_
   * - :class:`MQTT_SubscribeReturnCode <pcapkit.vendor.mqtt.subscribe_return_code.SubscribeReturnCode>`
     - MQTT Subscribe Return Codes [*]_
   * - :class:`MQTT_ReasonCode <pcapkit.vendor.mqtt.reason_code.ReasonCode>`
     - MQTT Reason Codes [*]_
   * - :class:`MQTT_PropertyIdentifier <pcapkit.vendor.mqtt.property_identifier.PropertyIdentifier>`
     - MQTT Property Identifiers [*]_
   * - :class:`MQTT_RetainHandling <pcapkit.vendor.mqtt.retain_handling.RetainHandling>`
     - MQTT Retain Handling Options [*]_

.. versionadded:: 1.12.0

.. note::

   The crawlers do not crawl: they read a ``DATA`` literal and define no ``LINK``
   (:ref:`const-vendor-pairing`), since the OASIS standards MQTT Version 3.1.1 and
   MQTT Version 5.0 request no IANA registry for the codes they define.

MQTT Control Packet Types
=========================

.. module:: pcapkit.vendor.mqtt.packet_type

Generates :class:`pcapkit.const.mqtt.packet_type.PacketType`.

.. autoclass:: pcapkit.vendor.mqtt.packet_type.PacketType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.packet_type.DATA
   :no-value:

MQTT Quality of Service Levels
==============================

.. module:: pcapkit.vendor.mqtt.qos

Generates :class:`pcapkit.const.mqtt.qos.QoS`.

.. autoclass:: pcapkit.vendor.mqtt.qos.QoS
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.qos.DATA
   :no-value:

MQTT Connect Return Codes
=========================

.. module:: pcapkit.vendor.mqtt.connect_return_code

Generates :class:`pcapkit.const.mqtt.connect_return_code.ConnectReturnCode`.

.. autoclass:: pcapkit.vendor.mqtt.connect_return_code.ConnectReturnCode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.connect_return_code.DATA
   :no-value:

MQTT Subscribe Return Codes
===========================

.. module:: pcapkit.vendor.mqtt.subscribe_return_code

Generates :class:`pcapkit.const.mqtt.subscribe_return_code.SubscribeReturnCode`.

.. autoclass:: pcapkit.vendor.mqtt.subscribe_return_code.SubscribeReturnCode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.subscribe_return_code.DATA
   :no-value:

MQTT Reason Codes
=================

.. module:: pcapkit.vendor.mqtt.reason_code

Generates :class:`pcapkit.const.mqtt.reason_code.ReasonCode`.

.. autoclass:: pcapkit.vendor.mqtt.reason_code.ReasonCode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.reason_code.DATA
   :no-value:

MQTT Property Identifiers
=========================

.. module:: pcapkit.vendor.mqtt.property_identifier

Generates :class:`pcapkit.const.mqtt.property_identifier.PropertyIdentifier`.

.. autoclass:: pcapkit.vendor.mqtt.property_identifier.PropertyIdentifier
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.property_identifier.DATA
   :no-value:

MQTT Retain Handling Options
============================

.. module:: pcapkit.vendor.mqtt.retain_handling

Generates :class:`pcapkit.const.mqtt.retain_handling.RetainHandling`.

.. autoclass:: pcapkit.vendor.mqtt.retain_handling.RetainHandling
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.mqtt.retain_handling.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901022
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc398718099
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc385349256
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html#_Toc384800444
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901031
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901029
.. [*] https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901169
