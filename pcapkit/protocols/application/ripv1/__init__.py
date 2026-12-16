# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""RIPv1 - Routing Information Protocol
==========================================

.. module:: pcapkit.protocols.application.ripv1

:mod:`pcapkit.protocols.application.ripv1` holds the dissector,
:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`, in
:mod:`~pcapkit.protocols.application.ripv1.protocol`, its header schemas in
:mod:`~pcapkit.protocols.application.ripv1.schema` and its data models in
:mod:`~pcapkit.protocols.application.ripv1.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.ripv1.protocol import RIPv1

# Header Schemas
from pcapkit.protocols.application.ripv1.schema import Entry as Schema_Entry
from pcapkit.protocols.application.ripv1.schema import RIPv1 as Schema_RIPv1

# Data Models
from pcapkit.protocols.application.ripv1.data import Entry as Data_Entry
from pcapkit.protocols.application.ripv1.data import OtherEntry as Data_OtherEntry
from pcapkit.protocols.application.ripv1.data import RIPv1 as Data_RIPv1

__all__ = ['RIPv1']
