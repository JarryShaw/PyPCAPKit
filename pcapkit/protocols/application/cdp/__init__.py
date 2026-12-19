# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""CDP - Cisco Discovery Protocol
====================================

.. module:: pcapkit.protocols.application.cdp

:mod:`pcapkit.protocols.application.cdp` holds the dissector,
:class:`~pcapkit.protocols.application.cdp.protocol.CDP`, in
:mod:`~pcapkit.protocols.application.cdp.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.cdp.schema` and its data models in
:mod:`~pcapkit.protocols.application.cdp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.application.cdp.protocol import CDP

# Header Schemas
from pcapkit.protocols.application.cdp.schema import CDP as Schema_CDP

# Data Models
from pcapkit.protocols.application.cdp.data import CDP as Data_CDP
from pcapkit.protocols.application.cdp.data import TLV as Data_TLV
from pcapkit.protocols.application.cdp.data import Address as Data_Address
from pcapkit.protocols.application.cdp.data import Prefix as Data_Prefix

__all__ = ['CDP']
