MQTTv311 - MQTT Version 3.1.1
=============================

.. module:: pcapkit.protocols.application.mqttv311
.. module:: pcapkit.protocols.application.mqttv311.protocol

:mod:`pcapkit.protocols.application.mqttv311.protocol` holds
:class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311`, the extractor for
the Control Packets of `MQTT Version 3.1.1`_, the OASIS Standard of Protocol Level 4,
a member of the :class:`~pcapkit.protocols.application.mqtt.protocol.MQTT` family.
Each layer is one Control Packet, its fixed header, variable header and payload,
and each packet type has a data model of its own:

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

A message's payload, the Application Message of a PUBLISH packet and the Will
Message and Password of a CONNECT packet, is kept as octets, as the standard gives
it no format.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.mqttv311.protocol.MQTTv311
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
   .. autoattribute:: _mimic
      :no-value:

.. _mimic-mode-mqttv311:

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
   * - MQTT 3.1.1,
       :class:`~pcapkit.protocols.application.mqttv311.protocol.MQTTv311`
     - unset
     - the format and value rules the class lists, among them fixed-header flags
       other than Table 2.2's, a PUBLISH packet of QoS 3, a string that is not
       well-formed UTF-8, a zero Packet Identifier, an empty topic and a
       misplaced wildcard character, warn on a parse and are refused on a
       construction
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_mqtt`` checks none of them
       (:file:`dissectors/packet-mqtt.c`), but for an empty Topic Name, Will
       Topic or Topic Filter, which it flags as ``ei_illegal_length`` and which
       warns as unset. It reads a PUBLISH packet of QoS 3 with a Packet
       Identifier, as :mod:`pcapkit` does. It takes the version of a packet from
       its connection's CONNECT packet, or from its ``default_version``
       preference, and joins a packet cut across segments
       (``tcp_dissect_pdus``), neither of which :mod:`pcapkit` follows, as it
       reads each layer from one segment's octets, with no session state: a
       packet whose octets name no version takes the
       :class:`~pcapkit.protocols.application.mqtt.protocol.MQTTContext`'s, and
       a cut one is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
   * -
     - ``dpkt``
     - as unset, since DPKT has no MQTT dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - each is read and built silently, as the ``MQTT`` layers check none of
       them (:file:`scapy/contrib/mqtt.py`), but for a PUBLISH packet of QoS 3,
       which warns as unset: ``MQTTPublish`` reads it with no Packet
       Identifier, which :mod:`pcapkit` does not follow, as Table 2.5 places
       one in a PUBLISH packet of every QoS above 0
   * - MQTT 3.1.1, a Remaining Length of more octets than its value takes,
       :meth:`~pcapkit.protocols.application.mqtt.protocol.MQTT._read_variable_integer`
     - unset
     - it warns on a parse and is refused on a construction, and a rebuild
       keeps its octets, which ``length_width`` holds (section 2.2.3)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_mqtt`` and
       ``get_mqtt_pdu_len`` read it with ``tvb_get_varint``, which checks no
       width (:file:`dissectors/packet-mqtt.c`). They read one of up to ten
       octets, ``FT_VARINT_MAX_LEN``, which :mod:`pcapkit` does not follow, as
       ten is Wireshark's bound for any varint rather than MQTT's: one not ended
       within four, where section 2.2.3 ends it, is kept as
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
   * -
     - ``dpkt``
     - as unset, since DPKT has no MQTT dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``VariableFieldLenField.getfield``
       reads one of up to four octets with no check of its width
       (:file:`scapy/contrib/mqtt.py`)

Data Models
-----------

.. module:: pcapkit.protocols.application.mqttv311.data

.. autoclass:: pcapkit.protocols.application.mqttv311.data.MQTTv311
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Connect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.ConnAck
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Publish
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Acknowledgement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Subscription
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Subscribe
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.SubAck
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Unsubscribe
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.mqttv311.data.Empty
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.mqttv311.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.mqttv311.const.MQTTV311_MIMIC_ACCEPT``, no longer
   defined or exported there; import
   :data:`pcapkit.protocols.application.mqttv311.mimic.MQTTV311_MIMIC_ACCEPT`
   (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.mqttv311.const.MQTTV311_LEVEL

.. autodata:: pcapkit.protocols.application.mqttv311.const.MQTTV311_ACKNOWLEDGEMENTS
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv311.const.MQTTV311_EMPTY
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv311.const.MQTTV311_SUBACK_CODES
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.mqttv311.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.mqttv311.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.mqttv311.mimic.MQTTV311_MIMIC_ACCEPT
   :no-value:

