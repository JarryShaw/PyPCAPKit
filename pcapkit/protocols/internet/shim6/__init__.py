# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""Shim6 - Level 3 Multihoming Shim Protocol for IPv6
========================================================

.. module:: pcapkit.protocols.internet.shim6

:mod:`pcapkit.protocols.internet.shim6` holds the dissector,
:class:`~pcapkit.protocols.internet.shim6.protocol.Shim6`, in
:mod:`~pcapkit.protocols.internet.shim6.protocol`, its header schema in
:mod:`~pcapkit.protocols.internet.shim6.schema`, its data models in
:mod:`~pcapkit.protocols.internet.shim6.data` and its constants in
:mod:`~pcapkit.protocols.internet.shim6.const`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.internet.shim6.protocol import Shim6

# Header Schemas
from pcapkit.protocols.internet.shim6.schema import Shim6 as Schema_Shim6

# Data Models
from pcapkit.protocols.internet.shim6.data import Option as Data_Option
from pcapkit.protocols.internet.shim6.data import Shim6 as Data_Shim6

__all__ = ['Shim6']
