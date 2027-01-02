# -*- coding: utf-8 -*-
"""BGP Route Refresh Subcodes
================================

.. module:: pcapkit.vendor.bgp.route_refresh_subtype

This module contains the vendor crawler for **BGP Route Refresh Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.route_refresh_subtype.RouteRefreshSubtype`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['RouteRefreshSubtype']


class RouteRefreshSubtype(Vendor):
    """BGP Route Refresh Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/route-refresh-subcodes.csv'


if __name__ == '__main__':
    RouteRefreshSubtype()
