# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""Follow SCTP Associations
==============================

.. module:: pcapkit.foundation.traceflow.sctp

:mod:`pcapkit.foundation.traceflow.sctp` holds the SCTP flow tracing class,
:class:`~pcapkit.foundation.traceflow.sctp.traceflow.SCTP`, in
:mod:`~pcapkit.foundation.traceflow.sctp.traceflow`, and its data models in
:mod:`~pcapkit.foundation.traceflow.sctp.data`.

Its data classes are importable as ``Data_*``.

.. versionadded:: 1.11.0

"""
from pcapkit.foundation.traceflow.sctp.traceflow import SCTP

# Data Models
from pcapkit.foundation.traceflow.sctp.data import Buffer as Data_Buffer
from pcapkit.foundation.traceflow.sctp.data import Index as Data_Index
from pcapkit.foundation.traceflow.sctp.data import Packet as Data_Packet

__all__ = ['SCTP']
