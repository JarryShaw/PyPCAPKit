# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""SSH - Secure Shell Transport Layer Protocol
=================================================

.. module:: pcapkit.protocols.application.ssh

:mod:`pcapkit.protocols.application.ssh` holds the dissector,
:class:`~pcapkit.protocols.application.ssh.protocol.SSH`, in
:mod:`~pcapkit.protocols.application.ssh.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.ssh.schema` and its data model in
:mod:`~pcapkit.protocols.application.ssh.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.11.0

"""
from pcapkit.protocols.application.ssh.protocol import SSH

# Header Schemas
from pcapkit.protocols.application.ssh.schema import SSH as Schema_SSH

# Data Models
from pcapkit.protocols.application.ssh.data import SSH as Data_SSH
from pcapkit.protocols.application.ssh.data import BinaryPacket as Data_BinaryPacket
from pcapkit.protocols.application.ssh.data import VersionExchange as Data_VersionExchange

__all__ = ['SSH']
