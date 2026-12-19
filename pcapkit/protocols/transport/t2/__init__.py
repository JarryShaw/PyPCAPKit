# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""T2 - Transportation Transport Protocol
============================================

.. module:: pcapkit.protocols.transport.t2

:mod:`pcapkit.protocols.transport.t2` holds the dissector,
:class:`~pcapkit.protocols.transport.t2.protocol.T2`, in
:mod:`~pcapkit.protocols.transport.t2.protocol`, its header schema in
:mod:`~pcapkit.protocols.transport.t2.schema` and its data model in
:mod:`~pcapkit.protocols.transport.t2.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.transport.t2.protocol import T2

# Header Schemas
from pcapkit.protocols.transport.t2.schema import T2 as Schema_T2

# Data Models
from pcapkit.protocols.transport.t2.data import T2 as Data_T2

__all__ = ['T2']
