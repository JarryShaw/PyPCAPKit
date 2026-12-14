# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""DDP - Direct Data Placement
=================================

.. module:: pcapkit.protocols.application.ddp

:mod:`pcapkit.protocols.application.ddp` holds the dissector,
:class:`~pcapkit.protocols.application.ddp.protocol.DDP`, in
:mod:`~pcapkit.protocols.application.ddp.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.ddp.schema` and its data models in
:mod:`~pcapkit.protocols.application.ddp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.ddp.protocol import DDP

# Header Schemas
from pcapkit.protocols.application.ddp.schema import DDP as Schema_DDP

# Data Models
from pcapkit.protocols.application.ddp.data import DDP as Data_DDP
from pcapkit.protocols.application.ddp.data import ReadRequest as Data_ReadRequest
from pcapkit.protocols.application.ddp.data import Terminate as Data_Terminate

__all__ = ['DDP']
