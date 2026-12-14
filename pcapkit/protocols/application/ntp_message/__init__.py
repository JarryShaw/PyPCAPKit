# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""NTPMessage - Network Time Protocol
========================================

.. module:: pcapkit.protocols.application.ntp_message

:mod:`pcapkit.protocols.application.ntp_message` holds the dissector of the NTP
message,
:class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`, in
:mod:`~pcapkit.protocols.application.ntp_message.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.ntp_message.schema` and its data models in
:mod:`~pcapkit.protocols.application.ntp_message.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.11.0

"""
from pcapkit.protocols.application.ntp_message.protocol import NTPMessage

# Header Schemas
from pcapkit.protocols.application.ntp_message.schema import NTPMessage as Schema_NTPMessage

# Data Models
from pcapkit.protocols.application.ntp_message.data import ExtensionField as Data_ExtensionField
from pcapkit.protocols.application.ntp_message.data import NTPMessage as Data_NTPMessage

__all__ = ['NTPMessage']
