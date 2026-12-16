# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""NNTP - Network News Transfer Protocol
===========================================

.. module:: pcapkit.protocols.application.nntp

:mod:`pcapkit.protocols.application.nntp` holds the dissector,
:class:`~pcapkit.protocols.application.nntp.protocol.NNTP`, in
:mod:`~pcapkit.protocols.application.nntp.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.nntp.schema` and its data model in
:mod:`~pcapkit.protocols.application.nntp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.nntp.protocol import NNTP

# Header Schemas
from pcapkit.protocols.application.nntp.schema import NNTP as Schema_NNTP

# Data Models
from pcapkit.protocols.application.nntp.data import NNTP as Data_NNTP
from pcapkit.protocols.application.nntp.data import Block as Data_Block
from pcapkit.protocols.application.nntp.data import Command as Data_Command
from pcapkit.protocols.application.nntp.data import Response as Data_Response

__all__ = ['NNTP']
