# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""L2TPv3 - Layer Two Tunnelling Protocol version 3
======================================================

.. module:: pcapkit.protocols.link.l2tpv3

:mod:`pcapkit.protocols.link.l2tpv3` holds the dissector,
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`, in
:mod:`~pcapkit.protocols.link.l2tpv3.protocol`, its header schema in
:mod:`~pcapkit.protocols.link.l2tpv3.schema` and its data model in
:mod:`~pcapkit.protocols.link.l2tpv3.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

# Header Schemas
from pcapkit.protocols.link.l2tpv3.schema import L2TPv3 as Schema_L2TPv3

# Data Models
from pcapkit.protocols.link.l2tpv3.data import Flags as Data_Flags
from pcapkit.protocols.link.l2tpv3.data import L2TPv3 as Data_L2TPv3
from pcapkit.protocols.link.l2tpv3.data import Sublayer as Data_Sublayer

__all__ = ['L2TPv3']
