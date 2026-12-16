# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""ENRP - Endpoint Handlespace Redundancy Protocol
=====================================================

.. module:: pcapkit.protocols.application.enrp

:mod:`pcapkit.protocols.application.enrp` holds the dissector,
:class:`~pcapkit.protocols.application.enrp.protocol.ENRP`, in
:mod:`~pcapkit.protocols.application.enrp.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.enrp.schema` and its data model in
:mod:`~pcapkit.protocols.application.enrp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.enrp.protocol import ENRP

# Header Schemas
from pcapkit.protocols.application.enrp.schema import ENRP as Schema_ENRP

# Data Models
from pcapkit.protocols.application.enrp.data import ENRP as Data_ENRP

__all__ = ['ENRP']
