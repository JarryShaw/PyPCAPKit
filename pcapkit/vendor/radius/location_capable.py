# -*- coding: utf-8 -*-
"""Location-Capable Attribute (Attribute 131)
================================================

.. module:: pcapkit.vendor.radius.location_capable

This module contains the vendor crawler for **Location-Capable Attribute
(Attribute 131)**, which is automatically generating
:class:`pcapkit.const.radius.location_capable.LocationCapable`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['LocationCapable']


class LocationCapable(ServiceType):
    """Location-Capable Attribute (Attribute 131)"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-23.csv'


if __name__ == '__main__':
    LocationCapable()
