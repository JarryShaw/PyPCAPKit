# -*- coding: utf-8 -*-
"""Requested-Location-Info Attribute (Attribute 132)
=======================================================

.. module:: pcapkit.vendor.radius.requested_location_info

This module contains the vendor crawler for **Requested-Location-Info Attribute
(Attribute 132)**, which is automatically generating
:class:`pcapkit.const.radius.requested_location_info.RequestedLocationInfo`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['RequestedLocationInfo']


class RequestedLocationInfo(ServiceType):
    """Requested-Location-Info Attribute (Attribute 132)"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-24.csv'


if __name__ == '__main__':
    RequestedLocationInfo()
