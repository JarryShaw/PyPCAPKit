# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 134, Management-Transport-Protection Attribute
================================================================================

.. module:: pcapkit.vendor.radius.management_transport_protection

This module contains the vendor crawler for **Values for RADIUS Attribute 134,
Management-Transport-Protection Attribute**, which is automatically generating
:class:`pcapkit.const.radius.management_transport_protection.ManagementTransportProtection`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['ManagementTransportProtection']


class ManagementTransportProtection(ServiceType):
    """Values for RADIUS Attribute 134, Management-Transport-Protection Attribute"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-26.csv'


if __name__ == '__main__':
    ManagementTransportProtection()
