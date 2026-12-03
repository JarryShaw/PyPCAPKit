# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""POP3 - Post Office Protocol - Version 3
=============================================

.. module:: pcapkit.protocols.application.pop3

:mod:`pcapkit.protocols.application.pop3` holds the dissector,
:class:`~pcapkit.protocols.application.pop3.protocol.POP3`, in
:mod:`~pcapkit.protocols.application.pop3.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.pop3.schema` and its data model in
:mod:`~pcapkit.protocols.application.pop3.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.10.0

"""
from pcapkit.protocols.application.pop3.protocol import POP3

# Header Schemas
from pcapkit.protocols.application.pop3.schema import POP3 as Schema_POP3

# Data Models
from pcapkit.protocols.application.pop3.data import POP3 as Data_POP3
from pcapkit.protocols.application.pop3.data import Challenge as Data_Challenge
from pcapkit.protocols.application.pop3.data import Command as Data_Command
from pcapkit.protocols.application.pop3.data import Response as Data_Response
from pcapkit.protocols.application.pop3.data import Tail as Data_Tail

__all__ = ['POP3']
