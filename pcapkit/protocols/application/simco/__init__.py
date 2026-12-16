# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""SIMCO - Simple Middlebox Configuration
============================================

.. module:: pcapkit.protocols.application.simco

:mod:`pcapkit.protocols.application.simco` holds the dissector,
:class:`~pcapkit.protocols.application.simco.protocol.SIMCO`, in
:mod:`~pcapkit.protocols.application.simco.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.simco.schema` and its data models in
:mod:`~pcapkit.protocols.application.simco.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.simco.protocol import SIMCO

# Header Schemas
from pcapkit.protocols.application.simco.schema import SIMCO as Schema_SIMCO

# Data Models
from pcapkit.protocols.application.simco.data import SIMCO as Data_SIMCO
from pcapkit.protocols.application.simco.data import \
    AddressTupleAttribute as Data_AddressTupleAttribute
from pcapkit.protocols.application.simco.data import Attribute as Data_Attribute
from pcapkit.protocols.application.simco.data import \
    CapabilitiesAttribute as Data_CapabilitiesAttribute
from pcapkit.protocols.application.simco.data import IntegerAttribute as Data_IntegerAttribute
from pcapkit.protocols.application.simco.data import OctetsAttribute as Data_OctetsAttribute
from pcapkit.protocols.application.simco.data import \
    PERParameterSetAttribute as Data_PERParameterSetAttribute
from pcapkit.protocols.application.simco.data import \
    PRRParameterSetAttribute as Data_PRRParameterSetAttribute
from pcapkit.protocols.application.simco.data import UnknownAttribute as Data_UnknownAttribute
from pcapkit.protocols.application.simco.data import VersionAttribute as Data_VersionAttribute

__all__ = ['SIMCO']
