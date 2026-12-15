# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""SNMPv2c - Community-based SNMPv2
======================================

.. module:: pcapkit.protocols.application.snmpv2c

:mod:`pcapkit.protocols.application.snmpv2c` holds the dissector,
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`, in
:mod:`~pcapkit.protocols.application.snmpv2c.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.snmpv2c.schema` and its data model in
:mod:`~pcapkit.protocols.application.snmpv2c.data`; the PDUs it carries are the
family's, in :mod:`pcapkit.protocols.application.snmp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

# Header Schemas
from pcapkit.protocols.application.snmpv2c.schema import SNMPv2c as Schema_SNMPv2c

# Data Models
from pcapkit.protocols.application.snmpv2c.data import SNMPv2c as Data_SNMPv2c

__all__ = ['SNMPv2c']
