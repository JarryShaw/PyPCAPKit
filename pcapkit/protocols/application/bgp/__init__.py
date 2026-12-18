# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGP - Border Gateway Protocol
===================================

.. module:: pcapkit.protocols.application.bgp

:mod:`pcapkit.protocols.application.bgp` holds the family base,
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, and the session state its
members share, :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, in
:mod:`~pcapkit.protocols.application.bgp.protocol`, and the data models of the
messages its BGP-2 member reads past the header but the OPEN in
:mod:`~pcapkit.protocols.application.bgp.data`.

Its data classes are importable as ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.bgp.protocol import BGP

# Data Models
from pcapkit.protocols.application.bgp.data import Message as Data_Message
from pcapkit.protocols.application.bgp.data import Notification as Data_Notification

__all__ = ['BGP']
