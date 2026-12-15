# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""NBAP - Node B Application Part
====================================

.. module:: pcapkit.protocols.application.nbap

:mod:`pcapkit.protocols.application.nbap` holds the dissector,
:class:`~pcapkit.protocols.application.nbap.protocol.NBAP`, in
:mod:`~pcapkit.protocols.application.nbap.protocol`, and its data model in
:mod:`~pcapkit.protocols.application.nbap.data`; its header schema is the
family's, :class:`~pcapkit.protocols.application.ap.schema.AP`.

Its data class is importable as ``Data_NBAP``.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.nbap.protocol import NBAP

# Data Models
from pcapkit.protocols.application.nbap.data import NBAP as Data_NBAP

__all__ = ['NBAP']
