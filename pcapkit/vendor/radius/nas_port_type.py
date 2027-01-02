# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 61, NAS-Port-Type
===================================================

.. module:: pcapkit.vendor.radius.nas_port_type

This module contains the vendor crawler for **Values for RADIUS Attribute 61,
NAS-Port-Type**, which is automatically generating
:class:`pcapkit.const.radius.nas_port_type.NASPortType`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['NASPortType']


class NASPortType(ServiceType):
    """Values for RADIUS Attribute 61, NAS-Port-Type"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-13.csv'


if __name__ == '__main__':
    NASPortType()
