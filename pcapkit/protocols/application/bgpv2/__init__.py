# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGPv2 - Border Gateway Protocol, BGP-2
============================================

.. module:: pcapkit.protocols.application.bgpv2

:mod:`pcapkit.protocols.application.bgpv2` holds the dissector,
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`, in
:mod:`~pcapkit.protocols.application.bgpv2.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.bgpv2.schema` and its data models in
:mod:`~pcapkit.protocols.application.bgpv2.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.bgpv2.protocol import BGPv2

# Header Schemas
from pcapkit.protocols.application.bgpv2.schema import BGPv2 as Schema_BGPv2

# Data Models
from pcapkit.protocols.application.bgpv2.data import BGPv2 as Data_BGPv2
from pcapkit.protocols.application.bgpv2.data import Open as Data_Open

__all__ = ['BGPv2']
