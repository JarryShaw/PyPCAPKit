# -*- coding: utf-8 -*-
"""Mimic Mode Tables for MQTTv311
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for MQTTv311, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.mqttv311.const import MQTTV311_MIMIC_ACCEPT
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them:
#: ``'accept'`` for the engines of
#: :data:`~pcapkit.protocols.application.mqttv311.const.MQTTV311_MIMIC_ACCEPT` (:issue:`4198`). A
#: site is ``'empty'``, an empty Topic Name or Topic Filter; ``'publish_qos'``, a PUBLISH packet of
#: QoS 3; ``'variable_integer'``, a Remaining Length of more octets than its value takes; or
#: ``'value'``, any other rule. Wireshark's ``dissect_mqtt`` (:file:`dissectors/packet-mqtt.c`)
#: checks none but an empty topic, which ``ei_illegal_length`` flags; the ``MQTT`` layers of
#: :file:`scapy/contrib/mqtt.py` check none and read a PUBLISH packet of QoS 3 with no Packet
#: Identifier; and DPKT has no MQTT layer.
MIMIC_RULES = RuleSet(*(Rule(site, engines, 'accept') for site, engines in MQTTV311_MIMIC_ACCEPT.items() if engines),
                            empty=(site for site, engines in MQTTV311_MIMIC_ACCEPT.items() if not engines))
