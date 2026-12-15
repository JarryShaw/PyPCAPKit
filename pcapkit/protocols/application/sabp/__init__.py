# -*- coding: utf-8 -*-
"""SABP - Service Area Broadcast Protocol
============================================

.. module:: pcapkit.protocols.application.sabp

:mod:`pcapkit.protocols.application.sabp` holds the dissector,
:class:`~pcapkit.protocols.application.sabp.protocol.SABP`, in
:mod:`~pcapkit.protocols.application.sabp.protocol`.

.. versionadded:: 1.12.0

"""
from pcapkit.protocols.application.sabp.protocol import SABP

__all__ = ['SABP']
