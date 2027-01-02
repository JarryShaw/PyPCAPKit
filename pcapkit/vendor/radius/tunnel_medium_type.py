# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 65, Tunnel-Medium-Type
========================================================

.. module:: pcapkit.vendor.radius.tunnel_medium_type

This module contains the vendor crawler for **Values for RADIUS Attribute 65,
Tunnel-Medium-Type**, which is automatically generating
:class:`pcapkit.const.radius.tunnel_medium_type.TunnelMediumType`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['TunnelMediumType']


class TunnelMediumType(ServiceType):
    """Values for RADIUS Attribute 65, Tunnel-Medium-Type"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-15.csv'


if __name__ == '__main__':
    TunnelMediumType()
