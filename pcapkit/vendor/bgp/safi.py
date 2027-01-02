# -*- coding: utf-8 -*-
"""Subsequent Address Family Identifiers (SAFI)
==================================================

.. module:: pcapkit.vendor.bgp.safi

This module contains the vendor crawler for **Subsequent Address Family Identifiers (SAFI)**,
which is automatically generating :class:`pcapkit.const.bgp.safi.SAFI`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['SAFI']


class SAFI(Vendor):
    """Subsequent Address Family Identifiers (SAFI)"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/safi-namespace/safi-namespace-2.csv'


if __name__ == '__main__':
    SAFI()
