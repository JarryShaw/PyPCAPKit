# -*- coding: utf-8 -*-
"""BGP ROUTE-REFRESH Message Error Subcodes
==============================================

.. module:: pcapkit.vendor.bgp.route_refresh_error

This module contains the vendor crawler for **BGP ROUTE-REFRESH Message Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.route_refresh_error.RouteRefreshError`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['RouteRefreshError']


class RouteRefreshError(Vendor):
    """BGP ROUTE-REFRESH Message Error Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/route-refresh-error-subcodes.csv'


if __name__ == '__main__':
    RouteRefreshError()
