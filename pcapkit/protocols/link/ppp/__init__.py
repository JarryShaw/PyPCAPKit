# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""PPP - Point-to-Point Protocol
===================================

.. module:: pcapkit.protocols.link.ppp

:mod:`pcapkit.protocols.link.ppp` holds the dissector,
:class:`~pcapkit.protocols.link.ppp.protocol.PPP`, in
:mod:`~pcapkit.protocols.link.ppp.protocol`, its header schema in
:mod:`~pcapkit.protocols.link.ppp.schema` and its data models in
:mod:`~pcapkit.protocols.link.ppp.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

"""
from pcapkit.protocols.link.ppp.protocol import PPP

# Header Schemas
from pcapkit.protocols.link.ppp.schema import PPP as Schema_PPP
from pcapkit.protocols.link.ppp.schema import BAPPacket as Schema_BAPPacket
from pcapkit.protocols.link.ppp.schema import CBCPPacket as Schema_CBCPPacket
from pcapkit.protocols.link.ppp.schema import ControlHeader as Schema_ControlHeader
from pcapkit.protocols.link.ppp.schema import ControlPacket as Schema_ControlPacket
from pcapkit.protocols.link.ppp.schema import LCPFormatPacket as Schema_LCPFormatPacket
from pcapkit.protocols.link.ppp.schema import LinkQualityReport as Schema_LinkQualityReport
from pcapkit.protocols.link.ppp.schema import Option as Schema_Option
from pcapkit.protocols.link.ppp.schema import OptionListField as Schema_OptionListField
from pcapkit.protocols.link.ppp.schema import VSNCPPacket as Schema_VSNCPPacket

# Data Models
from pcapkit.protocols.link.ppp.data import PPP as Data_PPP
from pcapkit.protocols.link.ppp.data import BAPPacket as Data_BAPPacket
from pcapkit.protocols.link.ppp.data import CBCPPacket as Data_CBCPPacket
from pcapkit.protocols.link.ppp.data import ControlPacket as Data_ControlPacket
from pcapkit.protocols.link.ppp.data import LCPFormatPacket as Data_LCPFormatPacket
from pcapkit.protocols.link.ppp.data import LinkQualityReport as Data_LinkQualityReport
from pcapkit.protocols.link.ppp.data import MultilinkHeader as Data_MultilinkHeader
from pcapkit.protocols.link.ppp.data import Option as Data_Option
from pcapkit.protocols.link.ppp.data import VSNCPPacket as Data_VSNCPPacket

__all__ = ['PPP']
