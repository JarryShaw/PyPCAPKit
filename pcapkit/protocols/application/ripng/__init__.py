# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""RIPng - RIPng for IPv6
============================

.. module:: pcapkit.protocols.application.ripng

:mod:`pcapkit.protocols.application.ripng` holds the dissector,
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng`, in
:mod:`~pcapkit.protocols.application.ripng.protocol`, its header schemas in
:mod:`~pcapkit.protocols.application.ripng.schema` and its data models in
:mod:`~pcapkit.protocols.application.ripng.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.ripng.protocol import RIPng

# Header Schemas
from pcapkit.protocols.application.ripng.schema import RTE as Schema_RTE
from pcapkit.protocols.application.ripng.schema import RIPng as Schema_RIPng

# Data Models
from pcapkit.protocols.application.ripng.data import RTE as Data_RTE
from pcapkit.protocols.application.ripng.data import RIPng as Data_RIPng

__all__ = ['RIPng']
