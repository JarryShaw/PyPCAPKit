# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""RIP - Routing Information Protocol
========================================

.. module:: pcapkit.protocols.application.rip

:mod:`pcapkit.protocols.application.rip` holds the family base,
:class:`~pcapkit.protocols.application.rip.protocol.RIP`, in
:mod:`~pcapkit.protocols.application.rip.protocol`, and the header schemas and
data models its RIPv1 and RIPv2 members share in
:mod:`~pcapkit.protocols.application.rip.schema` and
:mod:`~pcapkit.protocols.application.rip.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.rip.protocol import RIP

# Header Schemas
from pcapkit.protocols.application.rip.schema import Trigger as Schema_Trigger
from pcapkit.protocols.application.rip.schema import Update as Schema_Update
from pcapkit.protocols.application.rip.schema import UpdateRequest as Schema_UpdateRequest

# Data Models
from pcapkit.protocols.application.rip.data import Trigger as Data_Trigger
from pcapkit.protocols.application.rip.data import Update as Data_Update
from pcapkit.protocols.application.rip.data import UpdateRequest as Data_UpdateRequest

__all__ = ['RIP']
