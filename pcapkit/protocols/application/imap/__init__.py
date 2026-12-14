# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""IMAP - Internet Message Access Protocol
=============================================

.. module:: pcapkit.protocols.application.imap

:mod:`pcapkit.protocols.application.imap` holds the dissector,
:class:`~pcapkit.protocols.application.imap.protocol.IMAP`, in
:mod:`~pcapkit.protocols.application.imap.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.imap.schema` and its data model in
:mod:`~pcapkit.protocols.application.imap.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.11.0

"""
from pcapkit.protocols.application.imap.protocol import IMAP

# Header Schemas
from pcapkit.protocols.application.imap.schema import IMAP as Schema_IMAP

# Data Models
from pcapkit.protocols.application.imap.data import IMAP as Data_IMAP
from pcapkit.protocols.application.imap.data import Command as Data_Command
from pcapkit.protocols.application.imap.data import Continuation as Data_Continuation
from pcapkit.protocols.application.imap.data import ContinueReq as Data_ContinueReq
from pcapkit.protocols.application.imap.data import ServerData as Data_ServerData
from pcapkit.protocols.application.imap.data import Status as Data_Status
from pcapkit.protocols.application.imap.data import StringLiteral as Data_StringLiteral

__all__ = ['IMAP']
