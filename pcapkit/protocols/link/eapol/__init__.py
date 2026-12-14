# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""EAPOL - EAP over LANs
===========================

.. module:: pcapkit.protocols.link.eapol

:mod:`pcapkit.protocols.link.eapol` holds the dissector,
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL`, in
:mod:`~pcapkit.protocols.link.eapol.protocol`, its header schema in
:mod:`~pcapkit.protocols.link.eapol.schema` and its data model in
:mod:`~pcapkit.protocols.link.eapol.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.link.eapol.protocol import EAPOL

# Header Schemas
from pcapkit.protocols.link.eapol.schema import EAPOL as Schema_EAPOL

# Data Models
from pcapkit.protocols.link.eapol.data import EAPOL as Data_EAPOL

__all__ = ['EAPOL']
