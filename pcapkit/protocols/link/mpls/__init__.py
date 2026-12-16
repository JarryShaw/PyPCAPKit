# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""MPLS - Multiprotocol Label Switching
==========================================

.. module:: pcapkit.protocols.link.mpls

:mod:`pcapkit.protocols.link.mpls` holds the dissector,
:class:`~pcapkit.protocols.link.mpls.protocol.MPLS`, in
:mod:`~pcapkit.protocols.link.mpls.protocol`, its header schema in
:mod:`~pcapkit.protocols.link.mpls.schema` and its data model in
:mod:`~pcapkit.protocols.link.mpls.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.link.mpls.protocol import MPLS

# Header Schemas
from pcapkit.protocols.link.mpls.schema import MPLS as Schema_MPLS
from pcapkit.protocols.link.mpls.schema import LabelEntry as Schema_LabelEntry

# Data Models
from pcapkit.protocols.link.mpls.data import MPLS as Data_MPLS
from pcapkit.protocols.link.mpls.data import AdditionalData as Data_AdditionalData
from pcapkit.protocols.link.mpls.data import InitialOpcode as Data_InitialOpcode
from pcapkit.protocols.link.mpls.data import LabelEntry as Data_LabelEntry
from pcapkit.protocols.link.mpls.data import SubsequentOpcode as Data_SubsequentOpcode

__all__ = ['MPLS']
