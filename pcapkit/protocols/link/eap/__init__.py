# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""EAP - Extensible Authentication Protocol
==============================================

.. module:: pcapkit.protocols.link.eap

:mod:`pcapkit.protocols.link.eap` holds the dissector,
:class:`~pcapkit.protocols.link.eap.protocol.EAP`, in
:mod:`~pcapkit.protocols.link.eap.protocol`, its header schema in
:mod:`~pcapkit.protocols.link.eap.schema` and its data models in
:mod:`~pcapkit.protocols.link.eap.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.link.eap.protocol import EAP

# Header Schemas
from pcapkit.protocols.link.eap.schema import EAP as Schema_EAP

# Data Models
from pcapkit.protocols.link.eap.data import EAP as Data_EAP
from pcapkit.protocols.link.eap.data import Expanded as Data_Expanded
from pcapkit.protocols.link.eap.data import ExpandedNak as Data_ExpandedNak
from pcapkit.protocols.link.eap.data import ExpandedType as Data_ExpandedType
from pcapkit.protocols.link.eap.data import MD5Challenge as Data_MD5Challenge
from pcapkit.protocols.link.eap.data import Nak as Data_Nak
from pcapkit.protocols.link.eap.data import Text as Data_Text
from pcapkit.protocols.link.eap.data import TypeData as Data_TypeData

__all__ = ['EAP']
