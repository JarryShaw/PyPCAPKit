# -*- coding: utf-8 -*-
"""Entity Types (Attribute 127, Location-Information)
========================================================

.. module:: pcapkit.vendor.radius.entity_type

This module contains the vendor crawler for **Entity Types (Attribute 127,
Location-Information)**, which is automatically generating
:class:`pcapkit.const.radius.entity_type.EntityType`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['EntityType']


class EntityType(ServiceType):
    """Entity Types (Attribute 127, Location-Information)"""

    #: Value limit checker, of the Entity octet (:rfc:`5580#section-4.2`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-21.csv'


if __name__ == '__main__':
    EntityType()
