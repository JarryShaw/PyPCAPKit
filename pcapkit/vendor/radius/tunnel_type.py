# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 64, Tunnel-Type
=================================================

.. module:: pcapkit.vendor.radius.tunnel_type

This module contains the vendor crawler for **Values for RADIUS Attribute 64,
Tunnel-Type**, which is automatically generating
:class:`pcapkit.const.radius.tunnel_type.TunnelType`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['TunnelType']


class TunnelType(ServiceType):
    """Values for RADIUS Attribute 64, Tunnel-Type"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-14.csv'


if __name__ == '__main__':
    TunnelType()
