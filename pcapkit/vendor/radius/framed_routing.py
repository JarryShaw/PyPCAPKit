# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 10, Framed-Routing
====================================================

.. module:: pcapkit.vendor.radius.framed_routing

This module contains the vendor crawler for **Values for RADIUS Attribute 10,
Framed-Routing**, which is automatically generating
:class:`pcapkit.const.radius.framed_routing.FramedRouting`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['FramedRouting']


class FramedRouting(ServiceType):
    """Values for RADIUS Attribute 10, Framed-Routing"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-6.csv'


if __name__ == '__main__':
    FramedRouting()
