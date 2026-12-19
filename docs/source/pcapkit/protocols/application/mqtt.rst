MQTT - Message Queuing Telemetry Transport
==========================================

.. module:: pcapkit.protocols.application.mqtt
.. module:: pcapkit.protocols.application.mqtt.protocol

:mod:`pcapkit.protocols.application.mqtt.protocol` holds
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`, the abstract base of the
MQTT family at TCP port 1883 [*]_, and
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
the member where they can, by
:meth:`~pcapkit.protocols.application.mqtt.protocol.MQTT._version_of`:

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
refused without one rather than guessed (:ref:`protocol-family-dispatch`); on TCP
port 1883 it is then kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.mqtt.protocol import MQTTContext

   extraction = pcapkit.extract('mqtt.pcap', context=MQTTContext(5))

The context names one version for the whole parse, and learns nothing from a
CONNECT packet, so packets of connections at either version are never read by
another connection's. A segment may carry several Control Packets, and each
further one is a further layer of the member that read the first, as
:class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` reads its frames.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.mqtt.protocol.MQTT
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: length
   .. autoproperty:: info_name
   .. autoproperty:: type

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: from_data

   .. rubric:: Data Models

   .. automethod:: __length_hint__
   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _peek
   .. automethod:: _version_of
   .. automethod:: _read_fixed_header
   .. automethod:: _make_fixed_header
   .. automethod:: _read_variable_integer
   .. automethod:: _make_variable_integer
   .. automethod:: _read_integer
   .. automethod:: _read_binary_data
   .. automethod:: _make_binary_data
   .. automethod:: _decode_utf8
   .. automethod:: _make_utf8
   .. automethod:: _read_length
   .. automethod:: _read_end
   .. automethod:: _make_packet_id
   .. automethod:: _make_entries
   .. automethod:: _make_bytes
   .. automethod:: _make_flags
   .. automethod:: _check_flags
   .. automethod:: _check_publish_flags
   .. automethod:: _check_packet_id
   .. automethod:: _check_connect_flags
   .. automethod:: _check_acknowledge_flags
   .. automethod:: _check_entries
   .. automethod:: _check_topic_name
   .. automethod:: _check_topic_filter
   .. automethod:: _import_next_layer
   .. automethod:: _import_next_packet
   .. automethod:: _member_of_version
   .. automethod:: _construction_member

.. autoclass:: pcapkit.protocols.application.mqtt.protocol.MQTTContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: version

   .. rubric:: Methods

   .. automethod:: protocol

   .. rubric:: Data Models

   .. automethod:: __init__

Header Schemas
--------------

.. module:: pcapkit.protocols.application.mqtt.schema

.. autoclass:: pcapkit.protocols.application.mqtt.schema.MQTT
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.mqtt.schema.mqtt_variable_integer
.. autofunction:: pcapkit.protocols.application.mqtt.schema.mqtt_packet_length
.. autofunction:: pcapkit.protocols.application.mqtt.schema.mqtt_layer_length

Data Models
-----------

.. module:: pcapkit.protocols.application.mqtt.data

.. autoclass:: pcapkit.protocols.application.mqtt.data.MQTT
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.mqtt.const

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_PROTOCOL_NAME

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_LEVELS

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_HEADER_MIN

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_HEAD_MAX

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_VARIABLE_INTEGER_MAX

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_VARIABLE_INTEGER_OCTETS

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_STRING_MAX

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_FLAGS_0010
   :no-value:

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_PACKET_IDENTIFIED
   :no-value:

.. autodata:: pcapkit.protocols.application.mqtt.const.MQTT_WILDCARDS
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/MQTT
