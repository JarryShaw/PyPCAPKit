# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGPv3 - Border Gateway Protocol 3
=======================================

.. module:: pcapkit.protocols.application.bgpv3

:mod:`pcapkit.protocols.application.bgpv3` holds the dissector,
:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`, in
:mod:`~pcapkit.protocols.application.bgpv3.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.bgpv3.schema` and its data models in
:mod:`~pcapkit.protocols.application.bgpv3.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.bgpv3.protocol import BGPv3

# Header Schemas
from pcapkit.protocols.application.bgpv3.schema import BGPv3 as Schema_BGPv3

# Data Models
from pcapkit.protocols.application.bgpv3.data import BGPv3 as Data_BGPv3
from pcapkit.protocols.application.bgpv3.data import Open as Data_Open

__all__ = ['BGPv3']
