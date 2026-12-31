# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""UDP - User Datagram Protocol
==================================

.. module:: pcapkit.protocols.transport.udp

:mod:`pcapkit.protocols.transport.udp` holds the dissector,
:class:`~pcapkit.protocols.transport.udp.protocol.UDP`, in
:mod:`~pcapkit.protocols.transport.udp.protocol`, its header schema in
:mod:`~pcapkit.protocols.transport.udp.schema` and its data model in
:mod:`~pcapkit.protocols.transport.udp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.transport.udp.protocol import UDP

# Header Schemas
from pcapkit.protocols.transport.udp.schema import UDP as Schema_UDP
from pcapkit.protocols.transport.udp.schema import EndOfOptionList as Schema_EndOfOptionList
from pcapkit.protocols.transport.udp.schema import MaximumDatagramSize as Schema_MaximumDatagramSize
from pcapkit.protocols.transport.udp.schema import NoOperation as Schema_NoOperation
from pcapkit.protocols.transport.udp.schema import Option as Schema_Option
from pcapkit.protocols.transport.udp.schema import UnassignedOption as Schema_UnassignedOption

# Data Models
from pcapkit.protocols.transport.udp.data import UDP as Data_UDP
from pcapkit.protocols.transport.udp.data import EndOfOptionList as Data_EndOfOptionList
from pcapkit.protocols.transport.udp.data import MaximumDatagramSize as Data_MaximumDatagramSize
from pcapkit.protocols.transport.udp.data import NoOperation as Data_NoOperation
from pcapkit.protocols.transport.udp.data import Option as Data_Option
from pcapkit.protocols.transport.udp.data import UnassignedOption as Data_UnassignedOption

__all__ = ['UDP']
