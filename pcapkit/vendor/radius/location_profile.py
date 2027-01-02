# -*- coding: utf-8 -*-
"""Location Profiles (Attribute 127, Location-Information)
=============================================================

.. module:: pcapkit.vendor.radius.location_profile

This module contains the vendor crawler for **Location Profiles (Attribute 127,
Location-Information)**, which is automatically generating
:class:`pcapkit.const.radius.location_profile.LocationProfile`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['LocationProfile']


class LocationProfile(ServiceType):
    """Location Profiles (Attribute 127, Location-Information)"""

    #: Value limit checker, of the Code octet (:rfc:`5580#section-4.2`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-20.csv'


if __name__ == '__main__':
    LocationProfile()
