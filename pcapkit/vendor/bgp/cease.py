# -*- coding: utf-8 -*-
"""BGP Cease NOTIFICATION Message Subcodes
=============================================

.. module:: pcapkit.vendor.bgp.cease

This module contains the vendor crawler for **BGP Cease NOTIFICATION Message Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.cease.Cease`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Cease']


class Cease(Vendor):
    """BGP Cease NOTIFICATION Message Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-8.csv'


if __name__ == '__main__':
    Cease()
