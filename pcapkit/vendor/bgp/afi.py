# -*- coding: utf-8 -*-
"""Address Family Numbers
============================

.. module:: pcapkit.vendor.bgp.afi

This module contains the vendor crawler for **Address Family Numbers**,
which is automatically generating :class:`pcapkit.const.bgp.afi.AFI`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['AFI']


class AFI(Vendor):
    """Address Family Numbers"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/address-family-numbers/address-family-numbers-2.csv'


if __name__ == '__main__':
    AFI()
