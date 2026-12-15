# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""SNMP - Simple Network Management Protocol
===============================================

.. module:: pcapkit.protocols.application.snmp

:mod:`pcapkit.protocols.application.snmp` holds the family base,
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, in
:mod:`~pcapkit.protocols.application.snmp.protocol`, the data models of the PDUs
SNMPv2c and SNMPv3 share in :mod:`~pcapkit.protocols.application.snmp.data`, and
their ASN.1 modules in :mod:`~pcapkit.protocols.application.snmp.asn1`.

Its data classes are importable as ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.snmp.protocol import SNMP

# Data Models
from pcapkit.protocols.application.snmp.data import PDU as Data_PDU
from pcapkit.protocols.application.snmp.data import BulkPDU as Data_BulkPDU
from pcapkit.protocols.application.snmp.data import Value as Data_Value
from pcapkit.protocols.application.snmp.data import VarBind as Data_VarBind

__all__ = ['SNMP']
