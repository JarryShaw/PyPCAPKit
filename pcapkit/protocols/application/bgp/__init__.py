# -*- coding: utf-8 -*-
"""BGP - Border Gateway Protocol
===================================

.. module:: pcapkit.protocols.application.bgp

:mod:`pcapkit.protocols.application.bgp` holds the family base,
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, and the session state its
members share, :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, in
:mod:`~pcapkit.protocols.application.bgp.protocol`.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.bgp.protocol import BGP

__all__ = ['BGP']
