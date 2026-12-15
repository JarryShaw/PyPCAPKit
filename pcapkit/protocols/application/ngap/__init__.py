# -*- coding: utf-8 -*-
"""NGAP - NG application protocol
====================================

.. module:: pcapkit.protocols.application.ngap

:mod:`pcapkit.protocols.application.ngap` holds the dissector,
:class:`~pcapkit.protocols.application.ngap.protocol.NGAP`, in
:mod:`~pcapkit.protocols.application.ngap.protocol`.

.. versionremoved:: 1.12.0

   ``pcapkit.protocols.application.ngap.Schema_NGAP``,
   ``pcapkit.protocols.application.ngap.Data_NGAP``,
   ``pcapkit.protocols.application.ngap.Data_IE``,
   ``pcapkit.protocols.application.ngap.Data_Choice``,
   ``pcapkit.protocols.application.ngap.Data_BitString`` and
   ``pcapkit.protocols.application.ngap.Data_Sequence``, with no alias: the
   header schema and data models moved to :mod:`pcapkit.protocols.application.ap`,
   as ``Schema_AP``, ``Data_AP`` and the rest (:issue:`3012`).

"""
from pcapkit.protocols.application.ngap.protocol import NGAP

__all__ = ['NGAP']
