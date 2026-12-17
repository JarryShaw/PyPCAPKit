# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""BGP - Border Gateway Protocol
===================================

.. module:: pcapkit.protocols.application.bgp

:mod:`pcapkit.protocols.application.bgp` holds the family base,
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, and the session state its
members share, :class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, in
:mod:`~pcapkit.protocols.application.bgp.protocol`, and the data models its BGP-2
and BGP-3 members share in :mod:`~pcapkit.protocols.application.bgp.data`.

Its data classes are importable as ``Data_*``.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.bgp.protocol import BGP

# Data Models
from pcapkit.protocols.application.bgp.data import Address as Data_Address
from pcapkit.protocols.application.bgp.data import ASPath as Data_ASPath
from pcapkit.protocols.application.bgp.data import AttributeValue as Data_AttributeValue
from pcapkit.protocols.application.bgp.data import Integer as Data_Integer
from pcapkit.protocols.application.bgp.data import Message as Data_Message
from pcapkit.protocols.application.bgp.data import Notification as Data_Notification
from pcapkit.protocols.application.bgp.data import Origin as Data_Origin
from pcapkit.protocols.application.bgp.data import PathAttribute as Data_PathAttribute
from pcapkit.protocols.application.bgp.data import Update as Data_Update

__all__ = ['BGP']
