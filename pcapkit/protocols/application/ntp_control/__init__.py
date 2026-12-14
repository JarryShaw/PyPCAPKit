# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""NTPControl - NTP Control Message
======================================

.. module:: pcapkit.protocols.application.ntp_control

:mod:`pcapkit.protocols.application.ntp_control` holds the dissector of the NTP
control message,
:class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`, in
:mod:`~pcapkit.protocols.application.ntp_control.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.ntp_control.schema` and its data model in
:mod:`~pcapkit.protocols.application.ntp_control.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.11.0

"""
from pcapkit.protocols.application.ntp_control.protocol import NTPControl

# Header Schemas
from pcapkit.protocols.application.ntp_control.schema import NTPControl as Schema_NTPControl

# Data Models
from pcapkit.protocols.application.ntp_control.data import NTPControl as Data_NTPControl

__all__ = ['NTPControl']
