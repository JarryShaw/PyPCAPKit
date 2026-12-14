# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""MQTT - Message Queuing Telemetry Transport
================================================

.. module:: pcapkit.protocols.application.mqtt

:mod:`pcapkit.protocols.application.mqtt` holds the family base,
:class:`~pcapkit.protocols.application.mqtt.protocol.MQTT`, in
:mod:`~pcapkit.protocols.application.mqtt.protocol`, the header schema its members
share in :mod:`~pcapkit.protocols.application.mqtt.schema` and the data model they
extend in :mod:`~pcapkit.protocols.application.mqtt.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.mqtt.protocol import MQTT

# Header Schemas
from pcapkit.protocols.application.mqtt.schema import MQTT as Schema_MQTT

# Data Models
from pcapkit.protocols.application.mqtt.data import MQTT as Data_MQTT

__all__ = ['MQTT']
