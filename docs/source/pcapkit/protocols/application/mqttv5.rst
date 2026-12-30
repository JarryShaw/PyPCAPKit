MQTTv5 - MQTT Version 5.0
=========================

.. module:: pcapkit.protocols.application.mqttv5
.. module:: pcapkit.protocols.application.mqttv5.protocol

:mod:`pcapkit.protocols.application.mqttv5.protocol` holds
:class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`, the extractor for the
Control Packets of `MQTT Version 5.0`_, the OASIS Standard of Protocol Version 5, a
member of the :class:`~pcapkit.protocols.application.mqtt.protocol.MQTT` family. It
lays out MQTT 3.1.1's packets with properties (section 2.2.2) and reason codes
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

Each property is a :class:`~pcapkit.protocols.application.mqttv5.data.Property`, its
Property Identifier and its value, in the order the packet gives them. A PUBACK,
PUBREC, PUBREL, PUBCOMP, DISCONNECT or AUTH packet may omit its Reason Code and its
properties; its data model then holds :obj:`None` for them, and a rebuild omits them
again. A message's payload, the Application Message and the Will Payload, is kept as
octets, as its Payload Format Indicator is a property rather than a format.

.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.mqttv5.protocol.MQTTv5
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_control_packet
   .. automethod:: _make_control_packet
   .. automethod:: _maker_of
   .. automethod:: _read_properties
   .. automethod:: _make_properties
   .. automethod:: _check_properties
   .. automethod:: _make_reason
   .. automethod:: _check_reason
   .. autoattribute:: _mimic
      :no-value:

.. _mimic-mode-mqttv5:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - MQTT 5.0,
       :class:`~pcapkit.protocols.application.mqttv5.protocol.MQTTv5`
     - unset
     - the format and value rules the class lists, among them a property its
       packet does not take or takes once given twice, a Reason Code its packet
       does not take, a PUBLISH packet of QoS 3, an empty topic and a misplaced
       wildcard character, warn on a parse and are refused on a construction
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_mqtt`` checks none of them
       (:file:`dissectors/packet-mqtt.c`), but for an empty Topic Name without a
       Topic Alias, Will Topic or Topic Filter, which it flags as
       ``ei_illegal_length`` and which warns as unset. It reads a PUBLISH packet
       of QoS 3 with a Packet Identifier, and an AUTH packet of a Reason Code
       alone, as :mod:`pcapkit` does. It takes the version of a packet from its
       connection's CONNECT packet, or from its ``default_version`` preference,
       resolves a Topic Alias to the topic an earlier PUBLISH packet gave it, and
       joins a packet cut across segments (``tcp_dissect_pdus``), none of which
       :mod:`pcapkit` follows, as it reads each layer from one segment's octets,
       with no session state: a packet whose octets name no version takes the
       :class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext`'s, an
       aliased PUBLISH packet keeps its empty Topic Name, and a cut packet is kept
       as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. It reads the
       properties after an unassigned Property Identifier, or past the packet, as
       unknown octets, which :mod:`pcapkit` refuses instead, as only the
       identifier gives its value's length (section 2.2.2.2)
   * -
     - ``dpkt``
     - as unset, since DPKT has no MQTT dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - as unset, since the ``MQTT`` layers lay out MQTT 3.1.1's packets alone,
       with no properties, no reason code of the packets MQTT 5.0 adds one to,
       and no AUTH packet (:file:`scapy/contrib/mqtt.py`)
   * - MQTT 5.0, a Variable Byte Integer of more octets than its value takes,
       :meth:`~pcapkit.protocols.application.mqtt.protocol.MQTT._read_variable_integer`
     - unset
     - a Remaining Length, Property Length, Property Identifier or Subscription
       Identifier of more octets than its value takes warns on a parse and is
       refused on a construction, and a rebuild keeps its octets, which the
       data model's ``*_width`` fields hold (section 1.5.5)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_mqtt`` and
       ``dissect_mqtt_properties`` read it with ``tvb_get_varint`` or as
       ``ENC_VARINT_PROTOBUF``, which check no width, but for a Property
       Identifier, which warns as unset: ``dissect_mqtt_properties`` reads it
       as one octet, so takes a longer one's first octet for an unassigned
       identifier and the properties after it for unknown octets, which
       :mod:`pcapkit` does not follow, as section 2.2.2.2 makes the identifier
       a Variable Byte Integer (:file:`dissectors/packet-mqtt.c`). It reads one
       of up to ten octets, ``FT_VARINT_MAX_LEN``, which :mod:`pcapkit` does not
       follow either, as ten is Wireshark's bound for any varint rather than
       MQTT's: one not ended within four, where section 1.5.5 ends it, is kept
       as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
   * -
     - ``dpkt``
     - as unset, since DPKT has no MQTT dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - as unset, since the ``MQTT`` layers lay out MQTT 3.1.1's packets alone
       (:file:`scapy/contrib/mqtt.py`)

Data Models
-----------

.. module:: pcapkit.protocols.application.mqttv5.data

.. autoclass:: pcapkit.protocols.application.mqttv5.data.MQTTv5
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Property
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Connect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.ConnAck
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Publish
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.PublishResponse
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Subscription
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Subscribe
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.SubAck
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Unsubscribe
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.UnsubAck
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Empty
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Disconnect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv5.data.Auth
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.mqttv5.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.mqttv5.const.MQTTV5_MIMIC_ACCEPT``, no longer defined
   or exported there; import
   :data:`pcapkit.protocols.application.mqttv5.mimic.MQTTV5_MIMIC_ACCEPT`
   (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_LEVEL

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PUBLISH_RESPONSES
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_EMPTY
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASON_PACKETS
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_BYTE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_TWO_BYTE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_FOUR_BYTE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_VARIABLE_BYTE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_UTF8
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_BINARY
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PAIR
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_NON_ZERO
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_CONNECT
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_WILL
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_CONNACK
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_PUBLISH
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_RESPONSE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_SUBSCRIBE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_UNSUBSCRIBE
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_DISCONNECT
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_PROPERTIES_AUTH
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_CONNACK
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_PUBACK
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_PUBREL
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_SUBACK
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_UNSUBACK
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_DISCONNECT
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.const.MQTTV5_REASONS_AUTH
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.mqttv5.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.mqttv5.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv5.mimic.MQTTV5_MIMIC_ACCEPT
   :no-value:

