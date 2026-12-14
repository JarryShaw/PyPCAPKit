# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""TALI - Transport Adapter Layer Interface
==============================================

.. module:: pcapkit.protocols.application.tali

:mod:`pcapkit.protocols.application.tali` holds the dissector,
:class:`~pcapkit.protocols.application.tali.protocol.TALI`, in
:mod:`~pcapkit.protocols.application.tali.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.tali.schema` and its data model in
:mod:`~pcapkit.protocols.application.tali.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.tali.protocol import TALI

# Header Schemas
from pcapkit.protocols.application.tali.schema import TALI as Schema_TALI

# Data Models
from pcapkit.protocols.application.tali.data import TALI as Data_TALI

__all__ = ['TALI']
