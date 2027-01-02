# -*- coding: utf-8 -*-
"""BGP Path Attributes
=========================

.. module:: pcapkit.vendor.bgp.path_attribute

This module contains the vendor crawler for **BGP Path Attributes**,
which is automatically generating :class:`pcapkit.const.bgp.path_attribute.PathAttribute`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['PathAttribute']


class PathAttribute(Vendor):
    """BGP Path Attributes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-2.csv'


if __name__ == '__main__':
    PathAttribute()
