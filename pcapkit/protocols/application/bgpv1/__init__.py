# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGPv1 - Border Gateway Protocol, BGP-1
============================================

.. module:: pcapkit.protocols.application.bgpv1

:mod:`pcapkit.protocols.application.bgpv1` holds the dissector,
:class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`, in
:mod:`~pcapkit.protocols.application.bgpv1.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.bgpv1.schema` and its data models in
:mod:`~pcapkit.protocols.application.bgpv1.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.bgpv1.protocol import BGPv1

# Header Schemas
from pcapkit.protocols.application.bgpv1.schema import BGPv1 as Schema_BGPv1

# Data Models
from pcapkit.protocols.application.bgpv1.data import BGPv1 as Data_BGPv1
from pcapkit.protocols.application.bgpv1.data import Hop as Data_Hop
from pcapkit.protocols.application.bgpv1.data import Notification as Data_Notification
from pcapkit.protocols.application.bgpv1.data import Open as Data_Open
from pcapkit.protocols.application.bgpv1.data import Route as Data_Route
from pcapkit.protocols.application.bgpv1.data import Update as Data_Update

__all__ = ['BGPv1']
