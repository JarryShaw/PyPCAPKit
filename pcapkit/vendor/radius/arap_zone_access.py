# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 72, ARAP-Zone-Access
======================================================

.. module:: pcapkit.vendor.radius.arap_zone_access

This module contains the vendor crawler for **Values for RADIUS Attribute 72,
ARAP-Zone-Access**, which is automatically generating
:class:`pcapkit.const.radius.arap_zone_access.ARAPZoneAccess`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['ARAPZoneAccess']


class ARAPZoneAccess(ServiceType):
    """Values for RADIUS Attribute 72, ARAP-Zone-Access"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-16.csv'


if __name__ == '__main__':
    ARAPZoneAccess()
