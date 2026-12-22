# -*- coding: utf-8 -*-
"""constants for MQTT Version 3.1.1

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.mqtt.packet_type import PacketType as Enum_PacketType

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'MQTTV311_LEVEL', 'MQTTV311_ACKNOWLEDGEMENTS', 'MQTTV311_EMPTY', 'MQTTV311_SUBACK_CODES',
    'MQTTV311_MIMIC_ACCEPT',
]

#: The Protocol Level of MQTT Version 3.1.1 (section 3.1.2.2).
MQTTV311_LEVEL = 4
#: The packet types whose variable header is a Packet Identifier alone, with no
#: payload (sections 3.4 to 3.7 and 3.11).
MQTTV311_ACKNOWLEDGEMENTS = frozenset({Enum_PacketType.PUBACK, Enum_PacketType.PUBREC, Enum_PacketType.PUBREL,
                                       Enum_PacketType.PUBCOMP, Enum_PacketType.UNSUBACK})
#: The packet types with no variable header and no payload (sections 3.12 to 3.14).
MQTTV311_EMPTY = frozenset({Enum_PacketType.PINGREQ, Enum_PacketType.PINGRESP, Enum_PacketType.DISCONNECT})
#: The Return Codes a SUBACK packet may carry; the others are reserved and must not
#: be used (section 3.9.3).
MQTTV311_SUBACK_CODES = frozenset({0x00, 0x01, 0x02, 0x80})

#: The engines :data:`~pcapkit.utilities.config.MIMIC` names that read and build a
#: value silently, by the site of MQTT 3.1.1 breaking a rule; any other engine is as
#: unset there, as the MQTTv311 page's Mimic Mode table says.
MQTTV311_MIMIC_ACCEPT = {
    'value': frozenset({'wireshark', 'scapy'}),
    'empty': frozenset({'scapy'}),
    'publish_qos': frozenset({'wireshark'}),
    'variable_integer': frozenset({'wireshark', 'scapy'}),
}

#: Each site's verdicts, ``{site: {engine: verdict}}``, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: ``'accept'``
#: for the engines of :data:`MQTTV311_MIMIC_ACCEPT` (:issue:`4198`). A site is
#: ``'empty'``, an empty Topic Name or Topic Filter; ``'publish_qos'``, a PUBLISH
#: packet of QoS 3; ``'variable_integer'``, a Remaining Length of more octets than
#: its value takes; or ``'value'``, any other rule. Wireshark's ``dissect_mqtt``
#: (:file:`dissectors/packet-mqtt.c`) checks none but an empty topic, which
#: ``ei_illegal_length`` flags; the ``MQTT`` layers of :file:`scapy/contrib/mqtt.py`
#: check none and read a PUBLISH packet of QoS 3 with no Packet Identifier; and
#: DPKT has no MQTT layer.
_MQTTV311_MIMIC = {
    site: dict.fromkeys(engines, 'accept') for site, engines in MQTTV311_MIMIC_ACCEPT.items()
}  # type: dict[str, dict[str, Verdict]]
