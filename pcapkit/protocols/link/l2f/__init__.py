# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""L2F - Layer Two Forwarding Protocol
=========================================

.. module:: pcapkit.protocols.link.l2f

:mod:`pcapkit.protocols.link.l2f` holds the dissector,
:class:`~pcapkit.protocols.link.l2f.protocol.L2F`, in
:mod:`~pcapkit.protocols.link.l2f.protocol`, its header schema in
:mod:`~pcapkit.protocols.link.l2f.schema`, its data model in
:mod:`~pcapkit.protocols.link.l2f.data` and its constants in
:mod:`~pcapkit.protocols.link.l2f.const`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.link.l2f.protocol import L2F

# Header Schemas
from pcapkit.protocols.link.l2f.schema import L2F as Schema_L2F

# Data Models
from pcapkit.protocols.link.l2f.data import Flags as Data_Flags
from pcapkit.protocols.link.l2f.data import L2F as Data_L2F
from pcapkit.protocols.link.l2f.data import Message as Data_Message
from pcapkit.protocols.link.l2f.data import Suboption as Data_Suboption

__all__ = ['L2F']
