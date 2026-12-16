# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""RIPv2 - Routing Information Protocol version 2
====================================================

.. module:: pcapkit.protocols.application.ripv2

:mod:`pcapkit.protocols.application.ripv2` holds the dissector,
:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`, in
:mod:`~pcapkit.protocols.application.ripv2.protocol`, its header schemas in
:mod:`~pcapkit.protocols.application.ripv2.schema` and its data models in
:mod:`~pcapkit.protocols.application.ripv2.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.ripv2.protocol import RIPv2

# Header Schemas
from pcapkit.protocols.application.ripv2.schema import Authentication as Schema_Authentication
from pcapkit.protocols.application.ripv2.schema import AuthenticationTrailer as Schema_AuthenticationTrailer
from pcapkit.protocols.application.ripv2.schema import Entry as Schema_Entry
from pcapkit.protocols.application.ripv2.schema import RIPv2 as Schema_RIPv2

# Data Models
from pcapkit.protocols.application.ripv2.data import AuthenticationTrailer as Data_AuthenticationTrailer
from pcapkit.protocols.application.ripv2.data import CryptographicAuthentication as Data_CryptographicAuthentication
from pcapkit.protocols.application.ripv2.data import Entry as Data_Entry
from pcapkit.protocols.application.ripv2.data import OtherAuthentication as Data_OtherAuthentication
from pcapkit.protocols.application.ripv2.data import OtherEntry as Data_OtherEntry
from pcapkit.protocols.application.ripv2.data import PasswordAuthentication as Data_PasswordAuthentication
from pcapkit.protocols.application.ripv2.data import RIPv2 as Data_RIPv2

__all__ = ['RIPv2']
